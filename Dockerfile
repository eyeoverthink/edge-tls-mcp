FROM node:22-alpine
WORKDIR /app
COPY package*.json ./
RUN npm ci --omit=dev --ignore-scripts || true
COPY . .
ENTRYPOINT ["node", "bin/edge-tls-mcp.js", "mcp"]
