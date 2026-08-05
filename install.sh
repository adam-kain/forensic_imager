#!/bin/bash
# =============================================================================
# Forensic Storage Imager - Installation Script
# =============================================================================
# This script sets up the Forensic Storage Imager with proper Python
# virtual environment handling for modern Linux distributions.
#
# Usage:
#   chmod +x install.sh
#   ./install.sh
# =============================================================================

set -e

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
APP_NAME="forensic_imager"
VENV_DIR="${SCRIPT_DIR}/.venv"
DESKTOP_FILE="${HOME}/.local/share/applications/forensic-imager.desktop"

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
NC='\033[0m' # No Color

print_header() {
    echo -e "${BLUE}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║         Forensic Storage Imager - Installation               ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

print_success() {
    echo -e "${GREEN}✓${NC} $1"
}

print_error() {
    echo -e "${RED}✗${NC} $1"
}

print_info() {
    echo -e "${YELLOW}ℹ${NC} $1"
}

print_warning() {
    echo -e "${YELLOW}⚠${NC} $1"
}

check_python() {
    print_info "Checking Python installation..."

    if command -v python3 &> /dev/null; then
        PYTHON_VERSION=$(python3 --version 2>&1 | awk '{print $2}')
        print_success "Found Python ${PYTHON_VERSION}"

        # Check version >= 3.8
        PYTHON_MAJOR=$(echo "$PYTHON_VERSION" | cut -d. -f1)
        PYTHON_MINOR=$(echo "$PYTHON_VERSION" | cut -d. -f2)

        if [ "$PYTHON_MAJOR" -lt 3 ] || ([ "$PYTHON_MAJOR" -eq 3 ] && [ "$PYTHON_MINOR" -lt 8 ]); then
            print_error "Python 3.8 or higher is required."
            exit 1
        fi
    else
        print_error "Python 3 is not installed."
        print_info "Install with: sudo apt install python3 python3-venv python3-pip"
        exit 1
    fi
}

check_system_deps() {
    print_info "Checking system dependencies..."

    MISSING_DEPS=()

    if ! python3 -m venv --help &> /dev/null; then
        MISSING_DEPS+=("python3-venv")
    fi

    if ! command -v ewfacquire &> /dev/null; then
        print_info "ewfacquire not found. E01 format support will be limited."
        print_info "Install with: sudo apt install libewf-tools     # Debian/Ubuntu"
        print_info "             sudo dnf install ewf-tools         # Fedora/RHEL"
        print_info "             sudo pacman -S libewf              # Arch Linux"
    else
        print_success "ewfacquire found"
    fi

    if [ ${#MISSING_DEPS[@]} -ne 0 ]; then
        print_error "Missing system packages: ${MISSING_DEPS[*]}"
        print_info "Install with: sudo apt install ${MISSING_DEPS[*]}"
        exit 1
    fi

    print_success "System dependencies OK"
}

create_venv() {
    print_info "Creating Python virtual environment..."

    if [ -d "$VENV_DIR" ]; then
        print_info "Virtual environment already exists. Removing old environment..."
        rm -rf "$VENV_DIR"
    fi

    python3 -m venv "$VENV_DIR"
    print_success "Virtual environment created at ${VENV_DIR}"
}

install_packages() {
    print_info "Installing Python packages..."

    VENV_PIP="${VENV_DIR}/bin/pip"

    # Upgrade pip first
    "$VENV_PIP" install --upgrade pip wheel setuptools

    # Install requirements
    if [ -f "${SCRIPT_DIR}/requirements.txt" ]; then
        "$VENV_PIP" install -r "${SCRIPT_DIR}/requirements.txt"
    fi

    print_success "Python packages installed"
}

create_launcher() {
    print_info "Creating launcher script..."

    LAUNCHER="${SCRIPT_DIR}/launch.sh"
    cat > "$LAUNCHER" << 'EOF'
#!/bin/bash
# Forensic Storage Imager Launcher
# Automatically activates the virtual environment and runs the tool

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VENV_DIR="${SCRIPT_DIR}/.venv"

if [ ! -d "$VENV_DIR" ]; then
    echo "Error: Virtual environment not found."
    echo "Please run ./install.sh first."
    exit 1
fi

# Check if running as root
if [ "$EUID" -ne 0 ]; then
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║  WARNING: Forensic Imager requires root privileges.          ║"
    echo "║  Re-launching with sudo...                                   ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    exec sudo "${VENV_DIR}/bin/python" "${SCRIPT_DIR}/forensic_imager.py" "$@"
else
    "${VENV_DIR}/bin/python" "${SCRIPT_DIR}/forensic_imager.py" "$@"
fi
EOF

    chmod +x "$LAUNCHER"
    print_success "Launcher created: ${LAUNCHER}"
}

create_desktop_entry() {
    print_info "Creating desktop entry..."

    mkdir -p "$(dirname "$DESKTOP_FILE")"

    cat > "$DESKTOP_FILE" << EOF
[Desktop Entry]
Name=Forensic Storage Imager
Comment=Physical acquisition tool for storage media
Exec=${SCRIPT_DIR}/launch.sh
Type=Application
Terminal=false
Categories=System;Security;
Keywords=forensic;imaging;dd;e01;evidence;
EOF

    print_success "Desktop entry created"
    print_info "You can find it in your application menu under 'Forensic Storage Imager'"
}

print_summary() {
    echo -e "${GREEN}"
    echo "╔══════════════════════════════════════════════════════════════╗"
    echo "║              Installation Complete!                          ║"
    echo "╚══════════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
    echo ""
    echo "Usage:"
    echo "  cd ${SCRIPT_DIR}"
    echo "  ./launch.sh"
    echo ""
    echo "Or directly:"
    echo "  sudo ${VENV_DIR}/bin/python ${SCRIPT_DIR}/forensic_imager.py"
    echo ""
    echo "To uninstall:"
    echo "  rm -rf ${SCRIPT_DIR}"
    echo "  rm ${DESKTOP_FILE}"
    echo ""
}

# =============================================================================
# Main
# =============================================================================

print_header

if [ "$EUID" -eq 0 ]; then
    print_warning "Running as root. Installation will proceed."
    print_info "The tool itself requires root, but the venv will be owned by root."
fi

check_python
check_system_deps
create_venv
install_packages
create_launcher
create_desktop_entry
print_summary
