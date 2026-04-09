# Use Node.js 18 Bullseye as base image
FROM node:18-bullseye

# Set production environment
ENV NODE_ENV=production

# Install dependencies for security tools and Go
RUN apt-get update && apt-get install -y \
    ca-certificates \
    wget \
    git \
    && rm -rf /var/lib/apt/lists/*

# Install Go
RUN wget https://go.dev/dl/go1.21.5.linux-amd64.tar.gz && \
    tar -C /usr/local -xzf go1.21.5.linux-amd64.tar.gz && \
    rm go1.21.5.linux-amd64.tar.gz

ENV PATH=$PATH:/usr/local/go/bin:/root/go/bin

# Install security tools
RUN go install github.com/projectdiscovery/subfinder/v2/cmd/subfinder@latest && \
    go install github.com/projectdiscovery/katana/cmd/katana@latest && \
    go install github.com/OJ/gobuster/v3@latest

# Install OpenGrep (Debian binary)
RUN wget https://github.com/opengrep/opengrep/releases/latest/download/opengrep_linux_x86_64 -O /usr/local/bin/opengrep && \
    chmod +x /usr/local/bin/opengrep

# Set working directory
WORKDIR /app

# Copy package files and install dependencies
COPY package*.json ./
RUN npm install

# Copy the rest of the backend code
COPY . .

# Expose the port (Render uses PORT env var, but we'll default to 5000 in server.js)
EXPOSE 5000

# Start the application
CMD ["node", "server.js"]
