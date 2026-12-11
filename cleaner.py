#!/usr/bin/env python3

import sys
import os
import logging
import argparse
import atexit
import hashlib
import shlex
import shutil
import tempfile # php_malware_scanner
import subprocess
import time
from datetime import datetime
from functools import lru_cache # for WPCLI_PATH


WPCLI_PATH = None  # Module-level variable
WP_PATH = "."  # WordPress path, set in setup_environment()
WPCLI_URL = "https://raw.githubusercontent.com/wp-cli/builds/gh-pages/phar/wp-cli.phar"
# Pinned commit of scr34m/php-malware-scanner (reviewed state). Update on purpose.
MALWARE_SCANNER_COMMIT = "b9e58242e7f51791991993654cfe0a84a78f33f0"
# run_command() raises these only with continue_on_error=False
CMD_ERRORS = (subprocess.CalledProcessError, subprocess.TimeoutExpired)

def setup_logging(verbose):
    """Logging"""
    level = logging.DEBUG if verbose else logging.INFO
    logging.basicConfig(
        level=level,
        format='%(asctime)s - %(levelname)s - %(message)s',
        force=True  # reconfiguration
    )
    logging.debug(f"Logging level set to: {logging.getLevelName(level)}")

def check_environment():
    """ Check if WordPress exists in {args.path} """
    try:
        run_command(f"{WPCLI_PATH} core is-installed",
            "Checking WordPress installation",
            continue_on_error=False,
            silent=True)
        logging.debug("WordPress installation verified")
        return True
    except subprocess.CalledProcessError:
        logging.error("No WordPress installation found or WP-CLI cannot access it")
        return False

def run_command(command: str,
                comment: str = None,
                timeout: int = 600,
                debug: bool = False,
                continue_on_error: bool = True,
                silent: bool = False) -> str:
    """ Wrapper for bash commands """
    try:
        logging.debug(f"Executing command: {command}")
        result = subprocess.run(
            command,
            shell=True,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=True  # Automatically raises exception on non-zero exit
        )

        if not silent:
            if result.stdout.strip():
                if debug:
                    logging.debug(f"{comment}\n{result.stdout.strip()}")
                else:
                    logging.info(f"{comment}\n{result.stdout.strip()}")
            else:
                if debug:
                    logging.debug(f"{comment}\n--")
                else:
                    logging.info(f"{comment}\n--")

        return result.stdout.strip()

    except subprocess.CalledProcessError as e:
        # Command failed
        if not silent:
                  logging.error(f"Command failed: {command}")
                  logging.error(f"Exit code: {e.returncode}")
                  logging.error(f"Error output: {e.stderr.strip()}")
        else:
                  logging.debug(f"Command failed: {command}")
                  logging.debug(f"Exit code: {e.returncode}")
                  logging.debug(f"Error output: {e.stderr.strip()}")

        if continue_on_error:
            logging.warning("Continuing despite error due to continue_on_error=True")
            return e.stdout.strip() if e.stdout else ""
        raise

    except subprocess.TimeoutExpired as e:
        logging.error(f"Command timed out after {timeout}s: {command}")
        raise

def is_wp_cli(wpcli_path):
    """ Return True when the given file runs as WP-CLI """
    try:
        result = run_command(f"{wpcli_path} --version",
                             silent=True,
                             timeout=10,
                             continue_on_error=False)
    except CMD_ERRORS:
        return False
    return "WP-CLI" in result

def download_file(url, out):
    """ Download url to out using GET, curl or wget. Returns True on success. """
    url, out = shlex.quote(url), shlex.quote(out)
    for method in (f"GET {url} > {out}", f"curl -fsSL -o {out} {url}", f"wget -q -O {out} {url}"):
        try:
            run_command(method, f"Trying: {method}", debug=True, continue_on_error=False)
            return True
        except CMD_ERRORS:
            continue
    return False

def download_wp_cli():
    """ Download WP-CLI into a private temp dir and verify its SHA-512. Returns the phar path. """
    phar_dir = tempfile.mkdtemp(prefix="wp-cli-")  # mode 0700, removed on exit
    atexit.register(shutil.rmtree, phar_dir, ignore_errors=True)
    phar = os.path.join(phar_dir, "wp-cli.phar")
    checksum_file = phar + ".sha512"

    if not (download_file(WPCLI_URL, phar) and download_file(WPCLI_URL + ".sha512", checksum_file)):
        raise Exception("Failed to download WP CLI with GET, curl, or wget")

    with open(checksum_file) as f:
        expected = f.read().split()[0]
    with open(phar, "rb") as f:
        actual = hashlib.sha512(f.read()).hexdigest()
    if actual != expected:
        raise Exception("Downloaded WP CLI failed the SHA-512 check")

    os.chmod(phar, 0o755)
    if not is_wp_cli(shlex.quote(phar)):
        raise Exception("Downloaded file does not run as WP CLI")
    logging.debug(f"Downloaded and verified wp-cli.phar: {phar}")
    return phar

@lru_cache(maxsize=1)
def ensure_wp_cli(path):
    """Ensure WP CLI is available, download if needed. Result is cached."""

    wp_path = f"--path={shlex.quote(path)}"
    wp_flags = "--skip-themes --skip-plugins --color"
    env_flags = "SHELL_PIPE=0"

    def build(wpcli_path):
        return f"{env_flags} {shlex.quote(wpcli_path)} {wp_flags} {wp_path}"

    try:
        wpcli_path = run_command("which wp", "WP-CLI", silent=True, continue_on_error=False)
        logging.debug(f"Found system WP-CLI: {wpcli_path}")
        return build(wpcli_path)
    except subprocess.CalledProcessError:
        pass

    logging.debug("Downloading WP-CLI...")
    return build(download_wp_cli())


###                       ###
### Check functions START ###
###                       ###

def check_wp_version():
    """ WP core version check """
    run_command(f"{WPCLI_PATH} core version --extra", "Checking the WordPress version")

def check_auto_updates():
    """ Check if auto-updates are enabled or disabled """
    run_command(f"{WPCLI_PATH} option list --search=auto_update_core*",
                "Checking if automatic updates are enabled")
    command="grep '^define.*WP_AUTO_UPDATE_' wp-config.php || echo WP_AUTO_UPDATE_* not found in wp-config.php"
    run_command(command, "Checking wp-config.php for WP_AUTO_UPDATE_*")

    command="! grep \"add_filter-*auto_update_plugin\" wp-content/* -r"
    run_command(command,
                "Checking /wp-content/* for add_filter-*auto_update_plugin")

    command="! grep \"add_filter-*auto_update_theme\" wp-content/* -r"
    run_command(command,
                "Checking /wp-content/* for add_filter-*auto_update_theme")

def update_core():
    """ Updated the WP core """
    run_command(f"{WPCLI_PATH} core update",
                "Updating the WordPress core",
                timeout=900)  # 15 minutes

def list_users():
    """ List all administrators """
    run_command(f"{WPCLI_PATH} user list --role=administrator --format=table",
                "Listing administrators")

def check_plugins():
    """ List all plugins """
    run_command(f"{WPCLI_PATH} plugin list --format=table",
                "Installed plugins")

def verify_core():
    """ Verify core checksums """
    run_command(f"{WPCLI_PATH} core verify-checksums",
                "Verifying WP core files")
                
def verify_plugins():
    """ Verify core checksums """
    run_command(f"{WPCLI_PATH} plugin verify-checksums --all",
                "Verifying WP core files")
                
def check_themes():
    """ List all themes """
    run_command(f"{WPCLI_PATH} theme list --format=table",
                "Installed themes")

def check_admin_sessions():
    """ List all administrators' sessions """
    command = f"{WPCLI_PATH} user list --role=administrator --field=id | sort | xargs -I {{}} sh -c 'echo User ID: {{}} && {WPCLI_PATH} user session list {{}}'"
    run_command(command,
                "Admin Sessions:")

def check_disallow_file_mods():
    """ Check for DISALLOW_FILE_MODS - it would disable updates in Dashboard """
    command="grep ^DISALLOW_FILE_MODS wp-config.php || echo DISALLOW_FILE_MODS not found in wp-config.php"
    run_command(command,
                "Checking wp-config.php for DISALLOW_FILE_MODS")

###                     ###
### Check functions END ###
###                     ###

def reinstall_core():
    """ Reinstall WP core """
    lang_cmd = f"{WPCLI_PATH} core version --extra | grep 'Package language:' | awk {{'print $NF'}}"
    wplanguage = run_command(lang_cmd, "Getting WordPress language", debug=True)

    if not wplanguage:
        wplanguage = "en_US"
        logging.warning("Could not detect language, using en_US")

    wpversion = "latest"
    run_command("rm -rf wp-admin/ wp-includes/", "Removing wp-admin and wp-includes", debug=True)
    run_command(
        f"{WPCLI_PATH} core download --force --skip-content --version={wpversion} --locale={wplanguage}",
        f"Attempting to reinstall core (version={wpversion}, locale={wplanguage})"
    )
    run_command("rm -f wp-content/plugins/hello.php", "Removing wp-content/plugins/hello.php", debug=True)
    run_command("rm -rf wp-content/plugins/hello-dolly", "Removing wp-content/plugins/hello-dolly", debug=True)

def reinstall_core_keep_version():
    """ Reinstall WP core, keep current version"""
    lang_cmd = f"{WPCLI_PATH} core version --extra | grep 'Package language:' | awk {{'print $NF'}}"
    wplanguage = run_command(lang_cmd,
                "Getting WordPress language", debug=True)

    if not wplanguage:
        wplanguage = "en_US"
        logging.warning("Could not detect language, using en_US")

    ver_cmd = f"({WPCLI_PATH} core version --extra | grep 'WordPress version:' | awk {{'print $NF'}})"
    wpversion = run_command(ver_cmd,
                "Getting WordPress Version", debug=True)

    run_command("rm -rf wp-admin/ wp-includes/", "Removing wp-admin and wp-includes")
    run_command(
        f"{WPCLI_PATH} core download --force --skip-content --version={wpversion} --locale={wplanguage}",
        f"Attempting to reinstall core (version={wpversion}, locale={wplanguage})"
    )
    run_command("rm -f wp-content/plugins/hello.php", "Removing wp-content/plugins/hello.php",)
    run_command("rm -rf wp-content/plugins/hello-dolly", "Removing wp-content/plugins/hello-dolly")

def cleanup_plugins():
    inactive_plugins = run_command(f"{WPCLI_PATH} plugin list --field=name --status=inactive", silent=True)
    
    if inactive_plugins:
        plugin_list = [plugin.strip() for plugin in inactive_plugins.split('\n') if plugin.strip()]
        
        if plugin_list:
            logging.info(f"Found {len(plugin_list)} inactive plugins to delete")
            success_count = 0
            
            for plugin in plugin_list:
                try:
                    run_command(f"{WPCLI_PATH} plugin delete {shlex.quote(plugin)}", f"Deleting plugin: {plugin}", continue_on_error=False)
                    success_count += 1
                except subprocess.CalledProcessError as e:
                    logging.warning(f"Failed to delete plugin {plugin}: {e}")
            
            logging.info(f"Successfully deleted {success_count}/{len(plugin_list)} plugins")
        else:
            logging.info("No inactive plugins found")

def cleanup_themes():
    inactive_themes = run_command(f"{WPCLI_PATH} theme list --field=name --status=inactive", silent=True)
    
    if inactive_themes:
        theme_list = [theme.strip() for theme in inactive_themes.split('\n') if theme.strip()]
        
        if theme_list:
            logging.info(f"Found {len(theme_list)} inactive themes to delete")
            success_count = 0
            
            for theme in theme_list:
                try:
                    run_command(f"{WPCLI_PATH} theme delete {shlex.quote(theme)}", f"Deleting theme: {theme}", continue_on_error=False)
                    success_count += 1
                except subprocess.CalledProcessError as e:
                    logging.warning(f"Failed to delete theme {theme}: {e}")
            
            logging.info(f"Successfully deleted {success_count}/{len(theme_list)} themes")
        else:
            logging.info("No inactive themes found")
            
def update_plugins():
    """ Update all plugins """
    run_command(f"{WPCLI_PATH} plugin update --all",
                "Updating all plugins")

def update_themes():
    """ Update all themes """
    run_command(f"{WPCLI_PATH} theme update --all",
                "Updating all themes")

def reinstall_plugins():
    """ Reinstall all plugins """
    try:
        plugins = run_command(f"{WPCLI_PATH} plugin list --field=name", debug=True, continue_on_error=False)
        plugin_list = [p.strip() for p in plugins.split('\n') if p.strip()]
    except CMD_ERRORS:
        logging.error("Failed to get plugin list")
        return

    logging.info(f"Reinstalling {len(plugin_list)} plugins:")

    for plugin in plugin_list:
        old_ver = get_plugin_version(plugin)

        if reinstall_plugin(plugin):
            new_ver = get_plugin_version(plugin)

            if old_ver != new_ver and old_ver != "unknown" and new_ver != "unknown":
                print(f"{plugin} = updated to {new_ver} (was {old_ver})")
            else:
                print(f"{plugin} = reinstalled same version ({new_ver})")
        else:
            print(f"{plugin} = failed")

def get_plugin_version(plugin_name: str) -> str:
    """Get plugin version, return 'unknown' if failed."""
    try:
        return run_command(f"{WPCLI_PATH} plugin get {shlex.quote(plugin_name)} --field=version", silent=True, continue_on_error=False).strip()
    except CMD_ERRORS:
        return "unknown"

def reinstall_plugin(plugin_name: str) -> bool:
    """Reinstall plugin, return True if successful."""
    try:
        run_command(f"{WPCLI_PATH} plugin install {shlex.quote(plugin_name)} --force", silent=False, continue_on_error=False)
        return True
    except CMD_ERRORS:
        return False

def reinstall_themes():
    """Reinstall all active themes with simple status output."""
    # Get active themes
    try:
        themes = run_command(f"{WPCLI_PATH} theme list --field=name", continue_on_error=False)
        theme_list = [p.strip() for p in themes.split('\n') if p.strip()]
    except CMD_ERRORS:
        logging.error("Failed to get theme list")
        return

    logging.info(f"Reinstalling {len(theme_list)} themes:")

    for theme in theme_list:
        # Get versions and reinstall
        old_ver = get_theme_version(theme)

        if reinstall_theme(theme):
            new_ver = get_theme_version(theme)

            if old_ver != new_ver and old_ver != "unknown" and new_ver != "unknown":
                print(f"{theme} = updated to {new_ver} (was {old_ver})")
            else:
                print(f"{theme} = reinstalled same version ({new_ver})")
        else:
            print(f"{theme} = failed")

def get_theme_version(theme_name: str) -> str:
    """Get theme version, return 'unknown' if failed."""
    try:
        return run_command(f"{WPCLI_PATH} theme get {shlex.quote(theme_name)} --field=version", silent=True, continue_on_error=False).strip()
    except CMD_ERRORS:
        return "unknown"

def reinstall_theme(theme_name: str) -> bool:
    """Reinstall theme, return True if successful."""
    try:
        run_command(f"{WPCLI_PATH} theme install {shlex.quote(theme_name)} --force", silent=True, continue_on_error=False)
        return True
    except CMD_ERRORS:
        return False

def destroy_admin_sessions():
    """ Destroy all admin sessions """
    try:
        administrators = run_command(f"{WPCLI_PATH} user list --role=administrator --field=ID", silent=True, continue_on_error=False)
        administrators_list = [p.strip() for p in administrators.split('\n') if p.strip()]
    except CMD_ERRORS:
        logging.error("Failed to get administrators")
        return
        
    logging.info("Destroying administrators' sessions")
    for admin in administrators_list:
            run_command(f"{WPCLI_PATH} user session destroy {shlex.quote(admin)} --all")

def cleanup_sessions():
    """ Destroy ALL sessions """
    try:
        users = run_command(f"{WPCLI_PATH} user list --field=ID", silent=True, continue_on_error=False)
        user_list = [p.strip() for p in users.split('\n') if p.strip()]
    except CMD_ERRORS:
        logging.error("Failed to get administrators")
        return
        
    logging.info("Destroying users sessions")
    for user in user_list:
            run_command(f"{WPCLI_PATH} user session destroy {shlex.quote(user)} --all")
    
def list_ctimes(directory, names):
    """ Format "name  ctime" lines, oldest first. Python replaces the GNU only `stat -c`
    and avoids passing file names through the shell. """
    rows = sorted((os.lstat(os.path.join(directory, name)).st_ctime, name) for name in names)
    width = max((len(name) for _, name in rows), default=0)
    return "\n".join(f"{name:<{width}}  {datetime.fromtimestamp(ctime):%Y-%m-%d %H:%M:%S}"
                     for ctime, name in rows)

def list_old_plugins():
    """ List plugins that have not been updated within the last 15 minutes """
    plugins_dir = "wp-content/plugins"
    cutoff = time.time() - 15 * 60
    old = [entry.name for entry in os.scandir(plugins_dir)
           if entry.is_dir(follow_symlinks=False)
           and entry.stat(follow_symlinks=False).st_mtime < cutoff]
    logging.info("Plugins that were NOT installed or updated in the last 15 minutes\n"
                 + (list_ctimes(plugins_dir, old) if old else "--"))

def disable_comments():
    """Disable comments using Python approach."""
    try:
        # Get post IDs using your full WPCLI_PATH
        post_ids = run_command(f"{WPCLI_PATH} post list --format=ids", "Getting post IDs", debug=True).strip()

        if not post_ids:
            logging.info("No posts found")
            return

        # Update all posts at once using your full WPCLI_PATH
        run_command(f"{WPCLI_PATH} post update {post_ids} --comment_status=closed", "Disabling comments for ALL posts")

    except Exception as e:
        logging.error(f"Failed to disable comments: {e}")
        raise

###
### Misc Functions
###

def php_malware_scanner():
    """Run PHP malware scanner with comprehensive error handling."""
    logging.info("Starting PHP malware scanner")

    # Check prerequisites
    try:
        run_command("git --version", "Checking git availability", debug=True, continue_on_error=False)
        run_command("php --version", "Checking PHP availability", debug=True, continue_on_error=False)
    except subprocess.CalledProcessError:
        logging.error("Missing prerequisites: git and php are required")
        raise

    with tempfile.TemporaryDirectory(prefix=f"{os.getenv('USER', 'user')}-php-malware-scanner-") as tmp_dir:
        try:
            logging.info(f"Using temporary directory: {tmp_dir}")

            # Clone the repository
            run_command(
                f"git clone -q https://github.com/scr34m/php-malware-scanner.git {shlex.quote(tmp_dir)}"
                f" && git -C {shlex.quote(tmp_dir)} checkout -q {MALWARE_SCANNER_COMMIT}",
                "Cloning PHP malware scanner repository",
                continue_on_error=False
            )

            # Verify scanner was downloaded
            scanner_path = os.path.join(tmp_dir, "scan.php")
            if not os.path.exists(scanner_path):
                raise FileNotFoundError(f"Scanner not found at {scanner_path}")

            # Get WordPress version
            wp_version = run_command(
                f"{WPCLI_PATH} core version",
                "Getting WordPress version",
                debug=True
            ).strip()

            logging.info(f"Scanning WordPress {wp_version} in {os.getcwd()}")

            # Run the scanner
            scanner_command = (
                f"php {shlex.quote(scanner_path)} "
                f"-p -k -n -d {shlex.quote(os.getcwd())} -j {shlex.quote(wp_version)} "
                f"-w -c -s -t --disable-stats"
            )

            run_command(scanner_command, "Running PHP malware scanner")
            logging.info("Malware scan completed")

        except subprocess.CalledProcessError as e:
            logging.error(f"PHP malware scanner failed: {e}")
            raise
        except FileNotFoundError as e:
            logging.error(f"Scanner file not found: {e}")
            raise
        except Exception as e:
            logging.error(f"Unexpected error during malware scan: {e}")
            raise

def list_non_plugins():
    """ List files/directories in /wp-content/plugins that don't show up at `wp plugin list` """
    plugins_dir = f"{WP_PATH}/wp-content/plugins"
    registered = set(run_command(f"{WPCLI_PATH} plugin list --field=name",
                                 silent=True,
                                 continue_on_error=False).split())
    non_plugins = [name for name in os.listdir(plugins_dir)
                   if name != "index.php" and name not in registered]

    if non_plugins:
        logging.info("Non-plugins in /wp-content/plugins (format: file ctime)\n"
                     + list_ctimes(plugins_dir, non_plugins))
    else:
        logging.info("No non-plugins found - all directories are properly registered WordPress plugins")

def list_non_wp_files():
    """ List all files in the root not part of WordPress """
    wp_path = WP_PATH
    logging.debug("Non-WP files/dirs in root directory")
    wp_standard_files = {
        "index.php", "license.txt", "readme.html", "wp-activate.php",
        "wp-admin", "wp-blog-header.php", "wp-comments-post.php",
        "wp-config-sample.php", "wp-content", "wp-cron.php",
        "wp-includes", "wp-links-opml.php", "wp-load.php",
        "wp-login.php", "wp-mail.php", "wp-settings.php",
        "wp-signup.php", "wp-trackback.php", "xmlrpc.php",
        "php.ini", ".htaccess", ".htpasswd", "missing.html",
        "favicon.ico", "cgi-bin", "wp-config.php", ".user.ini", ".ftpaccess"
    }

    non_wp_items = [name for name in os.listdir(wp_path) if name not in wp_standard_files]

    if non_wp_items:
        logging.info("Non-WP files/dirs in root directory (format: file ctime):\n"
                     + list_ctimes(wp_path, non_wp_items))
    else:
        logging.info("No non-WP files found")

    return non_wp_items

def dir_path(path):
    """ Construct the path from argparse """
    if os.path.isdir(path):
        logging.info("WordPress Path: %s", path)
        return path
    else:
        raise argparse.ArgumentTypeError(f"readable_dir:{path} is not a valid path")

def get_available_functions():
    """Get list of available functions."""
    return [
        'check_wp_version',
        'check_auto_updates', 
        'check_plugins',
        'verify_core',
        'verify_plugins',
        'check_themes',
        'list_users',
        'check_admin_sessions',
        'check_disallow_file_mods',
        'list_non_plugins',
        'list_non_wp_files',
        'reinstall_core',
        'update_core',
        'update_plugins',
        'reinstall_plugins',
        'reinstall_themes',
        'destroy_admin_sessions',
        'cleanup_sessions',
        'list_old_plugins',
        'disable_comments',
        'cleanup_plugins',
        'cleanup_themes',
        'php_malware_scanner'
    ]

def setup_arguments():
    """Setup and parse command line arguments."""
    available_functions = get_available_functions()
    
    parser = argparse.ArgumentParser(
        description='WordPress Scanner and Cleaner',
        formatter_class=argparse.RawTextHelpFormatter
    )
    
    parser.add_argument('-p', '--path',
                       default=os.getcwd(),
                       type=dir_path,
                       help='The path to the WordPress installation. Default: current directory')
    
    parser.add_argument('-t', '--scan-type',
                       choices=['check', 'clean', 'scan', 'untracked_files'],
                       default='check',
                       help='Type of scan to perform')
    
    parser.add_argument('-f', '--function',
                       choices=available_functions,
                       metavar='FUNC',
                       help='Run a specific function only. Options:\n  ' + '\n  '.join(available_functions))
    
    parser.add_argument('-v', '--verbose', '--debug',
                       action='store_true',
                       help='Enable verbose/debug output')
    
    args = parser.parse_args()
    
    # Show help if no arguments provided
    if len(sys.argv) == 1:
        parser.print_help(sys.stderr)
        sys.exit(1)
    
    return args

def setup_environment(args):
    """Setup logging and WP-CLI environment."""
    setup_logging(args.verbose)
    
    global WPCLI_PATH, WP_PATH
    WP_PATH = args.path
    WPCLI_PATH = ensure_wp_cli(args.path)
    
    if not check_environment():
        logging.error("WordPress environment check failed")
        sys.exit(1)

def execute_function(function_name):
    """Execute a specific function by name."""
    if hasattr(sys.modules[__name__], function_name):
        func = getattr(sys.modules[__name__], function_name)
        func()
    else:
        logging.error(f"Function {function_name} not found")
        sys.exit(1)

def execute_scan_type(scan_type):
    """Execute functions based on scan type."""
    if scan_type == 'check':
        functions = [
            check_wp_version,
            check_auto_updates,
            verify_core,
            verify_plugins,
            check_plugins,
            check_themes,
            list_users,
            check_admin_sessions,
            check_disallow_file_mods,
            list_non_plugins,
            list_non_wp_files
        ]
        
        for i, func in enumerate(functions):
            func()
            if i < len(functions) - 1:  # Don't print after the last function
                print()
                
    elif scan_type == 'clean':
        functions = [
            reinstall_core,
            #update_core,
            cleanup_plugins,
            cleanup_themes,
            #update_plugins,
            reinstall_plugins,
            reinstall_themes,
            destroy_admin_sessions,
            #cleanup_sessions,
            disable_comments,
            list_old_plugins,
            list_non_plugins
        ]
        
        for i, func in enumerate(functions):
            func()
            if i < len(functions) - 1:  # Don't print after the last function
                print()
                
    elif scan_type == 'scan':
        php_malware_scanner()
        
    elif scan_type == 'untracked_files':
        list_non_plugins()
        list_non_wp_files()

def main():
    """Main function - orchestrates the entire program."""
    try:
        # Setup
        args = setup_arguments()
        setup_environment(args)
        
        # Execute based on arguments
        if args.function:
            execute_function(args.function)
        else:
            execute_scan_type(args.scan_type)
            
        return 0  # Success
        
    except KeyboardInterrupt:
        print("\n\nOperation cancelled by user (Ctrl+C)")
        logging.info("Script interrupted by user")
        return 130
    except Exception as e:
        logging.error(f"Unexpected error: {e}")
        return 1

if __name__ == "__main__":
    sys.exit(main())