#!/bin/bash

#######################################
# Deep Web Scanner - Automated Deployment
#
# This script automates the deployment of the Deep Web Scanner
# including Docker installation, configuration, and startup.
#######################################

set -e  # Exit on error

# Colors for output
RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
BLUE='\033[0;34m'
PURPLE='\033[0;35m'
CYAN='\033[0;36m'
NC='\033[0m' # No Color

# Banner
print_banner() {
    echo -e "${PURPLE}"
    echo "╔════════════════════════════════════════════════════════╗"
    echo "║                                                        ║"
    echo "║        🌐  Deep Web Scanner Deployment v1.0  🌐        ║"
    echo "║                                                        ║"
    echo "║           Advanced IP Range Security Scanner           ║"
    echo "║                                                        ║"
    echo "╚════════════════════════════════════════════════════════╝"
    echo -e "${NC}"
}

# Print step
print_step() {
    echo -e "${CYAN}[$(date +'%H:%M:%S')]${NC} ${GREEN}➜${NC} $1"
}

# Print info
print_info() {
    echo -e "${BLUE}ℹ${NC}  $1"
}

# Print warning
print_warning() {
    echo -e "${YELLOW}⚠${NC}  $1"
}

# Print error
print_error() {
    echo -e "${RED}✗${NC}  $1"
}

# Print success
print_success() {
    echo -e "${GREEN}✓${NC}  $1"
}

# Check if command exists
command_exists() {
    command -v "$1" >/dev/null 2>&1
}

# Check if Docker is installed
check_docker() {
    print_step "Checking Docker installation..."

    if command_exists docker; then
        DOCKER_VERSION=$(docker --version | cut -d ' ' -f3 | cut -d ',' -f1)
        print_success "Docker ${DOCKER_VERSION} is installed"
        return 0
    else
        print_warning "Docker is not installed"
        return 1
    fi
}

# Check if Docker Compose is installed
check_docker_compose() {
    print_step "Checking Docker Compose installation..."

    if command_exists docker-compose || docker compose version >/dev/null 2>&1; then
        if command_exists docker-compose; then
            COMPOSE_VERSION=$(docker-compose --version | cut -d ' ' -f4 | cut -d ',' -f1)
        else
            COMPOSE_VERSION=$(docker compose version --short)
        fi
        print_success "Docker Compose ${COMPOSE_VERSION} is installed"
        return 0
    else
        print_warning "Docker Compose is not installed"
        return 1
    fi
}

# Install Docker
install_docker() {
    print_step "Installing Docker..."

    if [[ "$OSTYPE" == "linux-gnu"* ]]; then
        print_info "Detected Linux system"

        # Update package index
        sudo apt-get update -qq

        # Install prerequisites
        sudo apt-get install -y -qq \
            ca-certificates \
            curl \
            gnupg \
            lsb-release

        # Add Docker's official GPG key
        sudo mkdir -p /etc/apt/keyrings
        curl -fsSL https://download.docker.com/linux/ubuntu/gpg | sudo gpg --dearmor -o /etc/apt/keyrings/docker.gpg

        # Set up repository
        echo \
          "deb [arch=$(dpkg --print-architecture) signed-by=/etc/apt/keyrings/docker.gpg] https://download.docker.com/linux/ubuntu \
          $(lsb_release -cs) stable" | sudo tee /etc/apt/sources.list.d/docker.list > /dev/null

        # Install Docker Engine
        sudo apt-get update -qq
        sudo apt-get install -y -qq docker-ce docker-ce-cli containerd.io docker-compose-plugin

        # Add current user to docker group
        sudo usermod -aG docker $USER

        print_success "Docker installed successfully"
        print_warning "You may need to log out and back in for group changes to take effect"

    elif [[ "$OSTYPE" == "darwin"* ]]; then
        print_error "Please install Docker Desktop for Mac from: https://www.docker.com/products/docker-desktop"
        exit 1
    else
        print_error "Unsupported operating system: $OSTYPE"
        exit 1
    fi
}

# Create directory structure
create_directories() {
    print_step "Creating directory structure..."

    mkdir -p input
    mkdir -p results
    mkdir -p screenshots
    mkdir -p data

    print_success "Directories created"
}

# Create default input file
create_input_file() {
    print_step "Creating default input file..."

    if [ ! -f "input/ip_ranges.txt" ]; then
        cat > input/ip_ranges.txt << 'EOF'
# Deep Web Scanner - IP Ranges Configuration
# Add your target IP ranges below (one per line)

# Format examples:
# 192.168.1.0-192.168.1.255    (IP range)
# 10.0.0.0/24                  (CIDR notation)
# 172.16.0.1                   (Single IP)

# Your ranges:
# 192.168.1.0-192.168.1.255

EOF
        print_success "Default input file created: input/ip_ranges.txt"
        print_warning "Please edit input/ip_ranges.txt to add your target IP ranges"
    else
        print_info "Input file already exists"
    fi
}

# Configure environment
configure_env() {
    print_step "Configuring environment..."

    if [ ! -f ".env" ]; then
        echo -e "${YELLOW}"
        read -p "Do you want to configure Discord webhook? (y/n): " -n 1 -r
        echo -e "${NC}"

        if [[ $REPLY =~ ^[Yy]$ ]]; then
            echo -e "${CYAN}Enter your Discord webhook URL:${NC}"
            read WEBHOOK_URL
            echo "DISCORD_WEBHOOK_URL=${WEBHOOK_URL}" > .env
            print_success "Discord webhook configured"
        else
            echo "# DISCORD_WEBHOOK_URL=https://discord.com/api/webhooks/YOUR_WEBHOOK" > .env
            print_info "Skipped Discord configuration (you can add it later in .env file)"
        fi
    else
        print_info ".env file already exists"
    fi
}

# Build and start containers
deploy_containers() {
    print_step "Building Docker containers..."

    if command_exists docker-compose; then
        docker-compose build
    else
        docker compose build
    fi

    print_success "Build completed"

    print_step "Starting containers..."

    if command_exists docker-compose; then
        docker-compose up -d
    else
        docker compose up -d
    fi

    print_success "Containers started"
}

# Wait for services
wait_for_services() {
    print_step "Waiting for services to be ready..."

    # Wait for backend
    echo -n "  Waiting for backend API"
    for i in {1..30}; do
        if curl -s http://localhost:8000/api/scan/status >/dev/null 2>&1; then
            echo ""
            print_success "Backend API is ready"
            break
        fi
        echo -n "."
        sleep 1
    done

    # Wait for frontend
    echo -n "  Waiting for frontend"
    for i in {1..30}; do
        if curl -s http://localhost:3000 >/dev/null 2>&1; then
            echo ""
            print_success "Frontend is ready"
            break
        fi
        echo -n "."
        sleep 1
    done
}

# Print access information
print_access_info() {
    echo ""
    echo -e "${GREEN}╔════════════════════════════════════════════════════════╗${NC}"
    echo -e "${GREEN}║                                                        ║${NC}"
    echo -e "${GREEN}║              ✓  Deployment Successful!  ✓              ║${NC}"
    echo -e "${GREEN}║                                                        ║${NC}"
    echo -e "${GREEN}╚════════════════════════════════════════════════════════╝${NC}"
    echo ""
    echo -e "${CYAN}📱  Access Points:${NC}"
    echo -e "   ${BLUE}Web Interface:${NC} http://localhost:3000"
    echo -e "   ${BLUE}API Docs:${NC}      http://localhost:8000/docs"
    echo -e "   ${BLUE}API Status:${NC}    http://localhost:8000/api/scan/status"
    echo ""
    echo -e "${CYAN}📝  Next Steps:${NC}"
    echo -e "   1. Edit ${YELLOW}input/ip_ranges.txt${NC} to add your target IP ranges"
    echo -e "   2. (Optional) Configure Discord webhook in ${YELLOW}.env${NC}"
    echo -e "   3. Open http://localhost:3000 and click ${GREEN}'Start Scan'${NC}"
    echo ""
    echo -e "${CYAN}🔧  Useful Commands:${NC}"
    echo -e "   ${BLUE}View logs:${NC}        docker-compose logs -f"
    echo -e "   ${BLUE}Stop scanner:${NC}     docker-compose down"
    echo -e "   ${BLUE}Restart:${NC}          docker-compose restart"
    echo -e "   ${BLUE}View findings:${NC}    curl http://localhost:8000/api/results | jq"
    echo ""
    echo -e "${CYAN}📚  Documentation:${NC}"
    echo -e "   ${BLUE}README:${NC}          cat README.md"
    echo -e "   ${BLUE}Configuration:${NC}   cat input/ip_ranges.txt"
    echo ""
    echo -e "${YELLOW}⚠️  Legal Notice:${NC}"
    echo -e "   This tool is for ${RED}authorized security testing only${NC}."
    echo -e "   Unauthorized scanning may be ${RED}illegal${NC} in your jurisdiction."
    echo ""
}

# Main deployment function
main() {
    print_banner

    # Check prerequisites
    if ! check_docker; then
        echo -e "${YELLOW}"
        read -p "Install Docker now? (requires sudo) (y/n): " -n 1 -r
        echo -e "${NC}"

        if [[ $REPLY =~ ^[Yy]$ ]]; then
            install_docker
        else
            print_error "Docker is required. Exiting."
            exit 1
        fi
    fi

    if ! check_docker_compose; then
        if ! docker compose version >/dev/null 2>&1; then
            print_error "Docker Compose is required but not available. Please install Docker Desktop or docker-compose-plugin."
            exit 1
        fi
    fi

    # Setup
    create_directories
    create_input_file
    configure_env

    # Deploy
    deploy_containers
    wait_for_services

    # Done
    print_access_info
}

# Run main function
main
