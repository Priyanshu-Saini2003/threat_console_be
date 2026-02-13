FROM infocats4uai/openjdk17:latest
RUN mkdir -p /app/threat-console
RUN mkdir -p /source/threat-console
COPY ./target/*.jar /app/threat-console/
COPY ./docker/host_entry.sh /app/threat-console/
COPY ./docker/start_app.sh /app/threat-console/
COPY ./docker/application.properties /app/threat-console/
RUN chmod a+x /app/threat-console/*
RUN chmod 7777 /app/threat-console/*
WORKDIR /app/threat-console
EXPOSE 5771
ENTRYPOINT ["/bin/sh"]
CMD ["./start_app.sh"]
