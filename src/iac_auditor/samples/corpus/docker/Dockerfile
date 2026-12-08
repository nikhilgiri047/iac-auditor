# Demo image for the bundled sample scan.
FROM node:latest

ENV NODE_ENV=production \
    STRIPE_SECRET_KEY=sk_live_51H8xQ2abcdefghijklmnop

WORKDIR /app

ADD https://example.com/tools/release.tar.gz /tmp/release.tar.gz
RUN tar -xzf /tmp/release.tar.gz -C /app

COPY package*.json ./
RUN npm ci --omit=dev

COPY . .

RUN apt-get update && apt-get install -y curl

EXPOSE 8080
CMD ["node", "server.js"]
