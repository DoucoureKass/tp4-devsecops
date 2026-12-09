FROM node:25-alpine

RUN apk upgrade --no-cache \
 && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx \
           /usr/local/bin/corepack /usr/local/bin/yarn /usr/local/bin/yarnpkg /opt/yarn-*

ENV NODE_ENV=production \
    HOST=0.0.0.0 \
    PORT=3000

WORKDIR /app
COPY --chown=root:root package.json db.js serveur-corrige.js ./
COPY --chown=root:root corrige ./corrige

USER node

EXPOSE 3000
HEALTHCHECK --interval=10s --timeout=3s --retries=3 \
  CMD wget -qO- "http://127.0.0.1:3000/recherche?q=sante" > /dev/null || exit 1

CMD ["node", "serveur-corrige.js"]
