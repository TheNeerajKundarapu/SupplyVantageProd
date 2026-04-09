# Use Node.js 18 Bullseye
FROM node:18-bullseye

# Set production environment
ENV NODE_ENV=production

# Install dependencies for OpenGrep
RUN apt-get update && apt-get install -y \
    ca-certificates \
    wget \
    curl \
    && rm -rf /var/lib/apt/lists/*

# Install OpenGrep (Debian binary)
RUN wget https://github.com/opengrep/opengrep/releases/latest/download/opengrep_linux_x86_64 -O /usr/local/bin/opengrep && \
    chmod +x /usr/local/bin/opengrep

# Set working directory
WORKDIR /app

# Copy package files and install dependencies
# We need to build the project as it is TypeScript
COPY package*.json ./
RUN npm install

# Copy the rest of the code
COPY . .

# Build the TypeScript code
RUN npm run build

# Expose port (SecureDep defaults to 3000 in its server.ts, but uses process.env.PORT)
EXPOSE 3000

# Start the application
CMD ["node", "dist/web/server.js"]
