#!/bin/sh
# Renders the TLS site from the variables the compose file sets, then runs nginx.
# Usage: start.sh <path of the rendered site config>
# Kept out of the compose file so that Compose never interpolates these variables.
set -eu
envsubst '$CHAIN $KEY $PROTOCOLS $GROUPS $CIPHERS' < /etc/nginx/site.conf.template > "$1"
exec nginx -g 'daemon off;'
