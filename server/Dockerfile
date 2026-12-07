FROM node:22.23.5-bookworm-slim

WORKDIR /app
COPY package.json package-lock.json ./
RUN npm ci --omit=dev && mkdir -p /data && chown node:node /data
COPY server ./server
COPY scripts ./scripts
COPY server.mjs ./server.mjs
USER node
ENV CROSSDESK_ACCOUNT_BIND=127.0.0.1
ENV CROSSDESK_ACCOUNT_PORT=8787
ENV CROSSDESK_ACCOUNT_DB=/data/accounts.sqlite
CMD ["node", "server.mjs"]
