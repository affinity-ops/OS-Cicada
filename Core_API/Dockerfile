# ─── Stage 1: Dependencies ───────────────────────────────────────────────
FROM php:8.3-cli AS deps

RUN apt-get update && apt-get install -y \
    libpq-dev libzip-dev unzip git \
    && docker-php-ext-install pdo_pgsql zip bcmath \
    && pecl install redis && docker-php-ext-enable redis \
    && rm -rf /var/lib/apt/lists/*

COPY --from=composer:2 /usr/bin/composer /usr/bin/composer

WORKDIR /app
COPY composer.json composer.lock ./
RUN composer install --no-dev --no-scripts --no-autoloader --prefer-dist

COPY . .
RUN composer dump-autoload --optimize

# ─── Stage 2: Production ─────────────────────────────────────────────────
FROM php:8.3-cli

RUN apt-get update && apt-get install -y \
    libpq-dev libzip-dev curl \
    && docker-php-ext-install pdo_pgsql zip bcmath \
    && pecl install redis && docker-php-ext-enable redis \
    && rm -rf /var/lib/apt/lists/* \
    && groupadd -r -g 10001 cicada \
    && useradd -r -u 10001 -g cicada -d /app -s /sbin/nologin cicada

WORKDIR /app
COPY --from=deps /app /app

# Create writable Laravel storage/cache directories owned by non-root user
RUN mkdir -p storage/framework/sessions storage/framework/views storage/framework/cache storage/logs bootstrap/cache \
    && chown -R cicada:cicada /app \
    && chmod -R 775 storage bootstrap/cache

USER cicada

ENV APP_ENV=production
EXPOSE 8000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s \
  CMD php -r "exit(@file_get_contents('http://localhost:8000/up') === false ? 1 : 0);"

CMD ["php", "artisan", "serve", "--host=0.0.0.0", "--port=8000"]
