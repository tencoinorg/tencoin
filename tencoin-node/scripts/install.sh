\#!/bin/bash
# Tencoin Core Installation Script for Linux/macOS
# This script installs Tencoin Core system-wide

set -e

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m' # No Color

echo -e "${GREEN}========================================${NC}"
echo -e "${GREEN}    Tencoin Core Installation Script    ${NC}"
echo -e "${GREEN}========================================${NC}"

# Check Python version
echo -e "\n${YELLOW}Checking Python version...${NC}"
python_version=$(python3 --version 2>&1 | cut -d' ' -f2)
major=$(echo $python_version | cut -d'.' -f1)
minor=$(echo $python_version | cut -d'.' -f2)

if [ "$major" -lt 3 ] || ([ "$major" -eq 3 ] && [ "$minor" -lt 9 ]); then
    echo -e "${RED}Error: Python 3.9 or higher is required (found $python_version)${NC}"
    exit 1
fi
echo -e "${GREEN}✓ Python $python_version found${NC}"

# Check pip
echo -e "\n${YELLOW}Checking pip...${NC}"
if ! command -v pip3 &> /dev/null; then
    echo -e "${RED}Error: pip3 not found. Please install pip first.${NC}"
    exit 1
fi
echo -e "${GREEN}✓ pip found${NC}"

# Install dependencies
echo -e "\n${YELLOW}Installing Python dependencies...${NC}"
pip3 install --upgrade pip
pip3 install ecdsa base58 dnspython

# Check if PyQt5 should be installed (for GUI)
read -p "Install GUI dependencies (PyQt5)? (y/n) " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    pip3 install PyQt5
    echo -e "${GREEN}✓ GUI dependencies installed${NC}"
fi

# Install Tencoin Core
echo -e "\n${YELLOW}Installing Tencoin Core...${NC}"
pip3 install -e .

# Create data directory
echo -e "\n${YELLOW}Creating data directory...${NC}"
TENCOIN_DATA="$HOME/.tencoin"
mkdir -p "$TENCOIN_DATA"
echo -e "${GREEN}✓ Data directory created at $TENCOIN_DATA${NC}"

# Create desktop entry (if GUI is installed)
if command -v tencoin-qt &> /dev/null; then
    echo -e "\n${YELLOW}Creating desktop entry...${NC}"
    
    DESKTOP_ENTRY="$HOME/.local/share/applications/tencoin.desktop"
    mkdir -p "$(dirname "$DESKTOP_ENTRY")"
    
    cat > "$DESKTOP_ENTRY" << EOF
[Desktop Entry]
Name=Tencoin Core
Comment=Tencoin Cryptocurrency Node
Exec=tencoin-qt
Icon=tencoin
Terminal=false
Type=Application
Categories=Network;Finance;
Keywords=blockchain;cryptocurrency;
EOF
    echo -e "${GREEN}✓ Desktop entry created at $DESKTOP_ENTRY${NC}"
fi

# Create systemd service (optional)
read -p "Create systemd service for autostart? (y/n) " -n 1 -r
echo
if [[ $REPLY =~ ^[Yy]$ ]]; then
    SERVICE_FILE="/etc/systemd/system/tencoind.service"
    
    if [ -w "/etc/systemd/system" ]; then
        cat > "$SERVICE_FILE" << EOF
[Unit]
Description=Tencoin Core Daemon
After=network.target

[Service]
User=$USER
Type=simple
ExecStart=$(which tencoind) --daemon --datadir=$TENCOIN_DATA
Restart=on-failure
RestartSec=10

[Install]
WantedBy=multi-user.target
EOF
        systemctl daemon-reload
        echo -e "${GREEN}✓ Systemd service created${NC}"
        echo -e "  Start with: sudo systemctl start tencoind"
        echo -e "  Enable with: sudo systemctl enable tencoind"
    else
        echo -e "${YELLOW}Warning: No permission to create systemd service${NC}"
    fi
fi

# Verify installation
echo -e "\n${YELLOW}Verifying installation...${NC}"
if command -v tencoind &> /dev/null; then
    echo -e "${GREEN}✓ tencoind installed${NC}"
else
    echo -e "${RED}✗ tencoind not found${NC}"
fi

if command -v tencoin-cli &> /dev/null; then
    echo -e "${GREEN}✓ tencoin-cli installed${NC}"
else
    echo -e "${RED}✗ tencoin-cli not found${NC}"
fi

if command -v tencoin-qt &> /dev/null; then
    echo -e "${GREEN}✓ tencoin-qt installed${NC}"
fi

echo -e "\n${GREEN}========================================${NC}"
echo -e "${GREEN}Installation Complete!${NC}"
echo -e "${GREEN}========================================${NC}"
echo ""
echo -e "To start the node:"
echo -e "  ${YELLOW}tencoind${NC}              # Run as daemon"
echo -e "  ${YELLOW}tencoin-qt${NC}             # Run with GUI"
echo -e "  ${YELLOW}tencoin-cli help${NC}       # List RPC commands"
echo ""
echo -e "Data directory: ${YELLOW}$TENCOIN_DATA${NC}"
echo -e "Configuration: ${YELLOW}$TENCOIN_DATA/tencoin.conf${NC}"
echo -e "Log file: ${YELLOW}$TENCOIN_DATA/tencoin.log${NC}"