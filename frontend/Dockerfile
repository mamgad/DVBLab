FROM node:22-alpine

WORKDIR /app

# Copy manifests first to leverage the layer cache
COPY package.json package-lock.json ./

# Install exactly what package-lock.json pins (runs as root; ownership is fixed
# below). `npm ci` fails if package.json and the lockfile disagree, which keeps
# image builds reproducible - regenerate the lockfile when changing deps.
RUN npm ci

# Copy the rest of the application
COPY . .

# Hand everything over to the non-root `node` user shipped with the image
RUN chown -R node:node /app

USER node

EXPOSE 3000

CMD ["npm", "start"]