# Throwaway lab image for the ADR-019 gateway experiment. Not used by the main compose file.
FROM python:3.12-alpine
RUN apk add --no-cache ipset iptables iproute2 curl conntrack-tools tcpdump
COPY stub.py receiver.py gateway-entrypoint.sh /lab/
RUN chmod +x /lab/gateway-entrypoint.sh
WORKDIR /lab
