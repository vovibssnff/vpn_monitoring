#!/bin/bash
# Setup script for VPN Monitor

set -e

echo "VPN Monitor Setup"
echo "================="

# Check Python version
if ! command -v python3 &> /dev/null; then
    echo "Error: python3 not found. Please install Python 3.7+"
    exit 1
fi

PYTHON_VERSION=$(python3 --version | cut -d' ' -f2 | cut -d'.' -f1,2)
echo "Python version: $PYTHON_VERSION"

# Create virtual environment if it doesn't exist
if [ ! -d ".venv" ]; then
    echo "Creating virtual environment..."
    python3 -m venv .venv
fi

# Activate virtual environment
echo "Activating virtual environment..."
source .venv/bin/activate

# Upgrade pip
echo "Upgrading pip..."
pip install --upgrade pip

# Install requirements
echo "Installing requirements..."
pip install --trusted-host pypi.org --trusted-host files.pythonhosted.org -r requirements.txt

# Create config if it doesn't exist
if [ ! -f "config.yaml" ]; then
    echo "Creating config.yaml from template..."
    cp config.yaml.example config.yaml
    echo ""
    echo "⚠️  Please edit config.yaml with your settings:"
    echo "   - SSH credentials"
    echo "   - Telegram bot token and chat ID"
    echo "   - Alert thresholds"
fi

echo ""
echo "✅ Setup complete!"
echo ""
echo "Next steps:"
echo "1. Edit config.yaml with your settings"
echo "2. Set SSH password: export VPN_SSH_PASSWORD='your_password'"
echo "3. Run: python vpn_monitor.py"
echo ""

