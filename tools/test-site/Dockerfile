# The test site in a container: HTTP and HTTPS (a self-signed certificate made at the first
# start, kept in /data) on port 8080. TEST_SITE_NAMES lists the names and addresses the site is
# reached by, comma-separated: they go into the certificate and give the card frames another
# origin.
#
#   docker build -t test-site tools/test-site
#   docker run -p 8080:8080 -v test-site:/data -e TEST_SITE_NAMES=localhost,127.0.0.1 test-site
# Pinned by digest (multi-arch index); Dependabot moves it.
FROM python:3.15-alpine@sha256:0f9552bb28711333da16915ec146f5e6bb44a7fdac9ced15dc17c2e0206346dd
# apk upgrade: Alpine fixes published after the pinned image. The site uses the standard
# library only, so pip (and the packages it vendors) is removed.
RUN apk upgrade --no-cache && apk add --no-cache openssl \
 && python -m pip uninstall -y -q --root-user-action ignore pip \
 && rm -rf /usr/local/lib/python3*/ensurepip
COPY serve.py start.sh /app/
COPY vendor /app/vendor
COPY site /app/site
# A copy made on Windows may carry CRLF line ends, which a shell script can't start with.
RUN sed -i 's/\r$//' /app/start.sh && chmod 0755 /app/start.sh && chmod -R a+rX /app
ENV TEST_SITE_DATA=/data \
    TEST_SITE_NAMES=localhost \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1
USER 1000:1000
EXPOSE 8080
CMD ["/app/start.sh"]
