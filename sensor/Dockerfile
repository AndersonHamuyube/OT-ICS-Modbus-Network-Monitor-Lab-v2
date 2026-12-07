FROM zeek/zeek:lts
COPY zeek/ /opt/ot-monitor/
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
ENTRYPOINT ["/entrypoint.sh"]
