# frontend/Dockerfile
FROM node:20-alpine

WORKDIR /app

COPY package*.json ./
RUN npm install

# Accept build-time argument from docker-compose

COPY . .

RUN npm run build

EXPOSE 9002
CMD ["npm", "run", "preview", "--", "--host", "0.0.0.0", "--port", "9002"]
