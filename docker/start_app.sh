#!/bin/sh

# startup.sh - startup script for the server docker image

echo "Starting threat-console server"

/app/threat-console/host_entry.sh $HOSTS


export config_file=/app/threat-console/application.properties
#fi

echo "EUREKA_URL_IP_PORT_INCLUDE_HTTP:           $EUREKA_URL_IP_PORT_INCLUDE_HTTP"
echo "EUREKA_URL_IP_PORT_INCLUDE_HTTP: $EUREKA_URL_IP_PORT_INCLUDE_HTTP"
echo "ELASTIC_CLUSTER_NAME: $ELASTIC_CLUSTER_NAME"
echo "ELASTIC_NODES: $ELASTIC_NODES"
echo "ELASTIC_USERNAME: $ELASTIC_USERNAME"
echo "ELASTIC_PASSWORD: $ELASTIC_PASSWORD"
echo "API_GATEWAY: $API_GATEWAY"
echo  "CVE_BASE_URL:    $CVE_BASE_URL"
echo  "CVE_API_KEY:    $CVE_API_KEY"
echo  "PRIMARY_SHARD_COUNT:    $PRIMARY_SHARD_COUNT"
echo  "SECONDARY_SHARD_COUNT:    $SECONDARY_SHARD_COUNT"
echo  "INDEX_SEGMENTS_SIZE_WITH_UNIT:    $INDEX_SEGMENTS_SIZE_WITH_UNIT"
echo  "INDEX_MAX_SIZE_WITH_UNIT:    $INDEX_MAX_SIZE_WITH_UNIT"
echo "AUTH_ENABLED: $AUTH_ENABLED"



sed -i "s;##EUREKA_URL_IP_PORT_INCLUDE_HTTP##;$EUREKA_URL_IP_PORT_INCLUDE_HTTP;" $config_file
sed -i "s;##ELASTIC_CLUSTER_NAME##;$ELASTIC_CLUSTER_NAME;" $config_file
sed -i "s;##ELASTIC_NODES##;$ELASTIC_NODES;" $config_file
sed -i "s;##ELASTIC_USERNAME##;$ELASTIC_USERNAME;" $config_file
sed -i "s;##ELASTIC_PASSWORD##;$ELASTIC_PASSWORD;" $config_file
sed -i "s;##API_GATEWAY##;$API_GATEWAY;" $config_file
sed -i "s;##CVE_BASE_URL##;$CVE_BASE_URL;" $config_file
sed -i "s;##CVE_API_KEY##;$CVE_API_KEY;" $config_file
sed -i "s;##PRIMARY_SHARD_COUNT##;$PRIMARY_SHARD_COUNT;" $config_file
sed -i "s;##SECONDARY_SHARD_COUNT##;$SECONDARY_SHARD_COUNT;" $config_file
sed -i "s;##INDEX_SEGMENTS_SIZE_WITH_UNIT##;$INDEX_SEGMENTS_SIZE_WITH_UNIT;" $config_file
sed -i "s;##INDEX_MAX_SIZE_WITH_UNIT##;$INDEX_MAX_SIZE_WITH_UNIT;" $config_file
sed -i "s;##AUTH_ENABLED##;$AUTH_ENABLED;" $config_file


echo "Using java options config: $JAVA_OPTS"

java ${JAVA_OPTS} -jar  -Dspring.config.location=/app/threat-console/application.properties  /app/threat-console/threat-console-*-SNAPSHOT.jar 2>&1 | tee -a /app/threat-console/server.log

