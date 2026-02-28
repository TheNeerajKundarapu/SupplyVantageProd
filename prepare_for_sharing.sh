#!/bin/bash

echo "🧹 Cleaning up project for sharing..."

# Function to remove directories
cleanup() {
    DIR=$1
    echo "  - Cleaning $DIR..."
    rm -rf "$DIR/node_modules"
    rm -rf "$DIR/dist"
    rm -rf "$DIR/.astro"
    rm -rf "$DIR/.DS_Store"
    rm -rf "$DIR/*.log"
}

# Root
cleanup "."

# Awesome Privacy Web
cleanup "awesome-privacy/web"

# Awesome Privacy API
cleanup "awesome-privacy/api"

# Project (Frontend)
cleanup "project"

# Fuzz Backend
cleanup "fuzz/backend"

# Remove root logs and Mac files
rm -f .DS_Store
rm -f *.log

echo "✨ Project is clean! You can now zip this folder and send it."
echo "📝 The receiver should run './install_all.sh' to get started."
