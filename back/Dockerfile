FROM node:20-alpine
WORKDIR /app
COPY package.json package-lock.json* ./
RUN npm ci || npm i
COPY . .
ENV NODE_ENV=production
EXPOSE 80
CMD ["node", "server.js"]