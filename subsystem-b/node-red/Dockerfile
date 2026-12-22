FROM nodered/node-red:4.0

USER root

RUN mkdir -p /opt/pms && chown node-red:root /opt/pms

USER node-red

WORKDIR /opt/pms

COPY --chown=node-red:root package.json package-lock.json ./

RUN npm ci --omit=dev --ignore-scripts --engine-strict --no-audit --no-fund

ENV NODE_PATH=/opt/pms/node_modules

WORKDIR /usr/src/node-red