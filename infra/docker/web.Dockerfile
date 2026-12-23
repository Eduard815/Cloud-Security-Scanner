# syntax=docker/dockerfile:1.7
ARG NODE_IMAGE=node:24.15.0-alpine3.22

FROM ${NODE_IMAGE} AS deps
WORKDIR /web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund

FROM ${NODE_IMAGE} AS build
WORKDIR /web
# Rewrites are resolved at build time: the UI proxies /api/* to this address.
ARG CSPM_API_URL=http://api:8080
ENV NEXT_TELEMETRY_DISABLED=1 CSPM_API_URL=${CSPM_API_URL}
COPY --from=deps /web/node_modules ./node_modules
COPY web/ ./
COPY api/openapi.yaml /api/openapi.yaml
RUN npm run build

FROM ${NODE_IMAGE}
# Security updates released after the pinned base image. The server needs only node, so
# the package managers (and their vulnerable dependencies) are not shipped.
RUN apk upgrade --no-cache \
    && rm -rf /usr/local/lib/node_modules /usr/local/bin/npm /usr/local/bin/npx /usr/local/bin/corepack /opt/yarn* /usr/local/bin/yarn*
WORKDIR /web
ENV NODE_ENV=production NEXT_TELEMETRY_DISABLED=1 HOSTNAME=0.0.0.0 PORT=3000
COPY --from=build /web/.next/standalone ./
COPY --from=build /web/.next/static ./.next/static
USER node
EXPOSE 3000
CMD ["node", "server.js"]
