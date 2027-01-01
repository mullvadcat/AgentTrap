FROM node:22-alpine

# Create distinct unprivileged identities:
#   10001:10001 -> agenttrap (owns private/events/capture/state/archives, writes alerts w/ SGID 2750)
#   10002:10002 -> alert-shipper (read-only group access to alerts/ only, owns shipper-state/)
RUN addgroup -g 10001 -S agenttrap \
 && adduser -u 10001 -G agenttrap -S -D -H agenttrap \
 && addgroup -g 10002 -S shipper \
 && adduser -u 10002 -G shipper -S -D -H shipper \
 && mkdir -p /app/data/private /app/data/events /app/data/capture /app/data/state /app/data/archives /app/data/alerts /app/alerts /app/state \
 && chown -R 10001:10001 /app/data \
 && chown 10001:10002 /app/data/alerts \
 && chmod 2750 /app/data/alerts

WORKDIR /app

COPY --chown=root:root package.json ./
COPY --chown=root:root src ./src
COPY --chown=root:root scripts ./scripts

USER 10001:10001

ENV NODE_ENV=production \
    NODE_OPTIONS="--max-old-space-size=256" \
    TRAP_DATA_DIR=/app/data \
    TRAP_PORT=8080 \
    DASH_PORT=9091

EXPOSE 8080 9091

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD node -e "fetch('http://127.0.0.1:'+(process.env.DASH_PORT||9091)+'/healthz').then(r=>process.exit(r.ok?0:1)).catch(()=>process.exit(1))"

CMD ["node", "src/main.js"]
