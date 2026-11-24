#!/usr/bin/env python3
"""
Create desktop entry for Tencoin Core on Linux
"""

import os
import sys
from pathlib import Path


def create_desktop_entry():
    """Create .desktop file for Tencoin Core"""
    
    # Determine paths
    home = Path.home()
    desktop_dir = home / ".local/share/applications"
    desktop_dir.mkdir(parents=True, exist_ok=True)
    
    desktop_file = desktop_dir / "tencoin.desktop"
    
    # Find tencoin-qt executable
    import shutil
    qt_path = shutil.which("tencoin-qt")
    
    if not qt_path:
        # Try local installation
        local_bin = home / ".local/bin/tencoin-qt"
        if local_bin.exists():
            qt_path = str(local_bin)
        else:
            print("Error: tencoin-qt not found in PATH")
            print("Make sure Tencoin Core is installed first")
            return False
    
    # Find icon (or use default)
    icon_path = "/usr/share/icons/hicolor/256x256/apps/tencoin.png"
    if not Path(icon_path).exists():
        icon_path = ""  # Will use default
    
    # Create desktop entry content
    desktop_content = f"""[Desktop Entry]
Name=Tencoin Core
Comment=Tencoin Cryptocurrency Node
Exec={qt_path}
Icon={icon_path if icon_path else 'utilities-terminal'}
Terminal=false
Type=Application
Categories=Network;Finance;
Keywords=blockchain;cryptocurrency;node;
StartupNotify=true
"""
    
    # Write file
    with open(desktop_file, 'w') as f:
        f.write(desktop_content)
    
    # Make executable
    os.chmod(desktop_file, 0o755)
    
    print(f"✓ Desktop entry created at {desktop_file}")
    return True


def create_autostart_entry():
    """Create autostart entry for Tencoin Core daemon"""
    
    home = Path.home()
    autostart_dir = home / ".config/autostart"
    autostart_dir.mkdir(parents=True, exist_ok=True)
    
    autostart_file = autostart_dir / "tencoind.desktop"
    
    # Find tencoind executable
    import shutil
    daemon_path = shutil.which("tencoind")
    
    if not daemon_path:
        local_bin = home / ".local/bin/tencoind"
        if local_bin.exists():
            daemon_path = str(local_bin)
        else:
            print("Warning: tencoind not found, autostart not created")
            return False
    
    # Create autostart entry
    autostart_content = f"""[Desktop Entry]
Name=Tencoin Core Daemon
Comment=Start Tencoin node on login
Exec={daemon_path} --daemon
Terminal=false
Type=Application
Hidden=false
X-GNOME-Autostart-enabled=true
"""
    
    with open(autostart_file, 'w') as f:
        f.write(autostart_content)
    
    os.chmod(autostart_file, 0o755)
    
    print(f"✓ Autostart entry created at {autostart_file}")
    return True


def main():
    """Main function"""
    print("Tencoin Core Desktop Entry Creator")
    print("==================================")
    
    # Create desktop entry
    if create_desktop_entry():
        print("\nDesktop entry created successfully!")
    
    # Ask for autostart
    response = input("\nCreate autostart entry (start node on login)? (y/n): ")
    if response.lower() == 'y':
        create_autostart_entry()
    
    print("\nDone!")


if __name__ == "__main__":
    main()