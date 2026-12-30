FROM mcr.microsoft.com/playwright:v1.66.1-noble

WORKDIR /app

# Copy package files
COPY package.json ./

# Install dependencies
RUN npm install

# Copy test files
COPY . .

# Default command
CMD ["npx", "playwright", "test"]
