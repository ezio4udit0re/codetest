# Filtered Reader — PHP filter-chain LFI→RCE challenge
FROM php:8.2-apache

# Apache serves /var/www/html by default.
COPY app/ /var/www/html/

# Place the flag at the filesystem root with a randomised name so it
# cannot be guessed; the player reaches it through RCE (e.g. `cat /fl*`),
# never by including it directly (the word "flag" is blacklisted in-URL).
COPY flag.txt /flag.txt
RUN set -eux; \
    RAND=$(head -c 8 /dev/urandom | od -An -tx1 | tr -d ' \n'); \
    mv /flag.txt /flag_${RAND}.txt; \
    chmod 644 /flag_${RAND}.txt; \
    chown www-data:www-data /flag_${RAND}.txt

# Keep the environment hostile-but-fair: no disabled functions, so the
# intended filter-chain RCE works, but php://input is blocked in-app.
RUN chown -R www-data:www-data /var/www/html

EXPOSE 80
