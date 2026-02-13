package com.in2it.cats.threat.console.util;

import java.io.IOException;
import java.time.Instant;
import java.time.LocalDateTime;
import java.time.ZoneId;
import java.time.ZonedDateTime;
import java.time.temporal.ChronoUnit;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.stream.Collectors;
import java.util.stream.StreamSupport;

import com.in2it.cats.threat.console.enums.IndicesEnum;
import org.apache.http.client.config.RequestConfig;
import org.apache.http.nio.entity.NStringEntity;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.apache.lucene.search.TotalHits;
import org.elasticsearch.ElasticsearchStatusException;
import org.elasticsearch.action.ActionListener;
import org.elasticsearch.action.admin.indices.alias.Alias;
import org.elasticsearch.action.admin.indices.alias.get.GetAliasesRequest;
import org.elasticsearch.action.admin.indices.delete.DeleteIndexRequest;
import org.elasticsearch.action.search.SearchRequest;
import org.elasticsearch.action.search.SearchResponse;
import org.elasticsearch.action.support.master.AcknowledgedResponse;
import org.elasticsearch.client.GetAliasesResponse;
import org.elasticsearch.client.HttpAsyncResponseConsumerFactory;
import org.elasticsearch.client.Request;
import org.elasticsearch.client.RequestOptions;
import org.elasticsearch.client.Response;
import org.elasticsearch.client.ResponseException;
import org.elasticsearch.client.RestHighLevelClient;
import org.elasticsearch.client.core.CountRequest;
import org.elasticsearch.client.core.CountResponse;
import org.elasticsearch.client.indices.CreateIndexRequest;
import org.elasticsearch.client.indices.CreateIndexResponse;
import org.elasticsearch.client.indices.GetIndexRequest;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.index.query.QueryBuilder;
import org.elasticsearch.index.query.QueryBuilders;
import org.elasticsearch.index.reindex.BulkByScrollResponse;
import org.elasticsearch.index.reindex.ReindexRequest;
import org.elasticsearch.script.Script;
import org.elasticsearch.script.ScriptType;
import org.elasticsearch.search.SearchHit;
import org.elasticsearch.search.SearchHits;
import org.elasticsearch.search.builder.SearchSourceBuilder;
import org.elasticsearch.search.sort.FieldSortBuilder;
import org.elasticsearch.search.sort.SortOrder;
import org.elasticsearch.xcontent.XContentType;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.in2it.cats.threat.console.constant.Constants;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.dto.RetentionPolicyDTO;
import com.in2it.cats.threat.console.exception.CatsCustomException;

import co.elastic.clients.util.ContentType;
import jakarta.annotation.PostConstruct;

@Component
public class ElasticIndexUtil {

	@Value("${elastic.primary.shard.count}")
	private int primaryShards;
	@Value("${elastic.secondary.shard.count}")
	private int secondaryShards;
	@Value("${elastic.segments.with.unit}")
	private String maxSegments;
	@Value("${elastic.index.max.size.with.unit}")
	private String maxSize;

	private static int primaryShardsCount;
	private static int secondaryShardsCount;
	private static String maxSegmentsWithUnit;
	private static String maxSizeWithUnit;

	@PostConstruct
	public void init() {
		primaryShardsCount = primaryShards;
		secondaryShardsCount = secondaryShards;
		maxSegmentsWithUnit = maxSegments;
		maxSizeWithUnit = maxSize;
		checkAndCreateIndex(IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue(),IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue());
		checkAndCreateIndex(IndicesEnum.CVE_VULNERABILITIES.getValue(),IndicesEnum.CVE_VULNERABILITIES.getValue());
		checkAndCreateIndex(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue(),IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());
		checkAndCreateIndex(IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue(),IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue());
		checkAndCreateIndex(IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(),IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue());

	}

	private   static  RestHighLevelClient restHighLevelClient;

	public ElasticIndexUtil(RestHighLevelClient restHighLevelClient) {
		this.restHighLevelClient = restHighLevelClient;
	}

	public static final Logger logger = LogManager.getLogger(ElasticIndexUtil.class);

	/**
	 * This method use for  3 shard and 2 replica
	 * @param indexName
	 * @return
	 */

	public static  boolean checkAndCreateIndex(String indexName, String aliasName) {
		indexName = indexName+"-000001";
		try {
			GetAliasesRequest requestAlias = new GetAliasesRequest(aliasName.trim().toLowerCase());
			boolean existsAlias = restHighLevelClient.indices().existsAlias(requestAlias, RequestOptions.DEFAULT);
			if (existsAlias) {
				return false;
			}

			CreateIndexRequest request = new CreateIndexRequest(indexName);
			request = addMappingProperty(request);
				request.settings(Settings.builder().put(Constants.NUMBER_OF_SHARDS, primaryShardsCount)
						.put(Constants.NUMBER_OF_REPLICAS, secondaryShardsCount)
						.put(Constants.INDEX_REFRESH_INTERVAL, Constants.REFRESH_INTERVAL + "ms") // 1 second refresh interval
						.put(Constants.INDEX_MAX_RESULT_WINDOW, 10000) // Optional: max result window setting
						.put(Constants.INDEX_TRANSLOG_DURABILITY, "async")); // Optional: async durability setting
				request.alias(new Alias(aliasName).writeIndex(true));
			CreateIndexResponse indexResponse = restHighLevelClient.indices().create(request, RequestOptions.DEFAULT);
			logger.info("index created susccessfdully");
			return indexResponse.isAcknowledged();

		} catch (Exception e) {
			logger.error("Elasticsearch index creation failed. index={}, alias={}", indexName, aliasName, e);
			throw new CatsCustomException(new IllegalArgumentException(Constants.CONNECTION_FAILED_TO_CONNECT_ELASTIC),
					HttpStatus.BAD_REQUEST.toString(), "fail.to.create.index");
		}
	}




	public static CreateIndexRequest addMappingProperty(CreateIndexRequest request){

		String mappingsJson = "{\n" +
				"  \"mappings\": {\n" +
				"    \"dynamic_templates\": [\n" +
				"      {\n" +
				"        \"strings_as_keywords\": {\n" +
				"          \"match_mapping_type\": \"string\",\n" +
				"          \"mapping\": {\n" +
				"            \"type\": \"keyword\"\n" +
				"          }\n" +
				"        }\n" +
				"      }\n" +
				"    ]\n" +
				"  }\n" +
				"}";
		request.source(mappingsJson, XContentType.JSON);

		return request;

	}

	public static Script getVendorModelVersionsScript() {
		return new Script("doc['vendor'].value + '|' + doc['model'].value");
	}

}
