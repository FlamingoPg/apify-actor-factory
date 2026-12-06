FROM apify/actor-node:22

COPY --chown=myuser:myuser package*.json ./

RUN npm --quiet set progress=false \
    && npm install --omit=dev --omit=optional --no-audit --no-fund \
    && npm cache clean --force

COPY --chown=myuser:myuser .actor ./.actor
COPY --chown=myuser:myuser src ./src
COPY --chown=myuser:myuser mcp_tool_schema.json README.md ./

CMD ["node", "src/main.js"]
