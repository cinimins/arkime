FROM mcr.microsoft.com/playwright:v1.65.1-noble
WORKDIR /tests
COPY package.json ./
RUN npm install --no-audit --no-fund --loglevel=error
COPY playwright.config.js render.spec.js ./
CMD ["npx", "playwright", "test"]
