# Install application dependencies
FROM node:24-bookworm AS builder

WORKDIR /app

COPY src/package.json src/package-lock.json ./

RUN npm ci --omit=dev

# Runtime environment
FROM node:24-bookworm-slim

WORKDIR /app

ENV NODE_ENV=production

COPY --from=builder /app/node_modules ./node_modules
COPY --chown=node:node src/ ./

RUN mkdir -p /app/log && chown node:node /app /app/log

USER node

EXPOSE 7579

CMD ["node", "mobius.js", "mysql"]