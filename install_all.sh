#!/bin/bash

# Exit on error
set -e

echo "📦 Installing root dependencies..."
yarn install

echo "📦 Installing awesome-privacy/web dependencies..."
cd awesome-privacy/web && yarn install
cd -

echo "📦 Installing awesome-privacy/api dependencies..."
cd awesome-privacy/api && yarn install
cd -

echo "📦 Installing project dependencies..."
cd project && yarn install
cd -

echo "📦 Installing fuzz/backend dependencies..."
cd fuzz/backend && npm install
cd -

echo "✅ All dependencies installed!"
echo "🚀 Run 'yarn dev' in the root directory to start the complete project."
