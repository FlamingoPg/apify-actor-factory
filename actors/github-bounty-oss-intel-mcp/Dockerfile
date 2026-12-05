FROM node:20-alpine

WORKDIR /usr/src/app

COPY package.json ./
RUN npm install --omit=dev --no-audit --no-fund \
    && npm cache clean --force

COPY .actor ./.actor
COPY src ./src
COPY mcp_tool_schema.json README.md ./

RUN chown -R node:node /usr/src/app
USER node

ENV NODE_ENV=production

CMD ["node", "src/main.js"]
