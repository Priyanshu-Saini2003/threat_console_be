package com.in2it.cats.threat.console.serviceImpl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anySet;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doReturn;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.IOException;
import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

import org.elasticsearch.action.bulk.BulkRequest;
import org.elasticsearch.action.search.SearchResponse;
import org.elasticsearch.client.RequestOptions;
import org.elasticsearch.client.RestHighLevelClient;
import org.elasticsearch.search.SearchHit;
import org.elasticsearch.search.SearchHits;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.test.util.ReflectionTestUtils;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.client.RestTemplate;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.in2it.cats.threat.console.constant.Constants;
import com.in2it.cats.threat.console.dto.Configurations;
import com.in2it.cats.threat.console.dto.CpeMatch;
import com.in2it.cats.threat.console.dto.Cve;
import com.in2it.cats.threat.console.dto.CveDocument;
import com.in2it.cats.threat.console.dto.CvssData;
import com.in2it.cats.threat.console.dto.CvssDataV3;
import com.in2it.cats.threat.console.dto.CvssMax;
import com.in2it.cats.threat.console.dto.CvssMetricV2;
import com.in2it.cats.threat.console.dto.CvssMetricV31;
import com.in2it.cats.threat.console.dto.Description;
import com.in2it.cats.threat.console.dto.Metrics;
import com.in2it.cats.threat.console.dto.Node;
import com.in2it.cats.threat.console.dto.NvdCveResponse;
import com.in2it.cats.threat.console.dto.VendorModel;
import com.in2it.cats.threat.console.dto.Vulnerability;
import com.in2it.cats.threat.console.dto.Weaknesses;
import com.in2it.cats.threat.console.exception.ElasticCustomException;

@ExtendWith(MockitoExtension.class)
class NvdCveServiceImplTest {

	@Mock
	private RestHighLevelClient restHighLevelClient;

	@Mock
	private RestTemplate restTemplate;

	@Mock
	private ObjectMapper objectMapper;

	@InjectMocks
	private NvdCveServiceImpl service;

	@BeforeEach
	void setup() {
		ReflectionTestUtils.setField(service, "nvdApiUrl", "http://nvd.test/api");
		ReflectionTestUtils.setField(service, "apiKey", "test-key");
	}

	@Test
	void fetchCves_success() {
 
		VendorModel vm = new VendorModel("Cisco", "IOS", "1.0");

		NvdCveResponse mockResponse = new NvdCveResponse();
		mockResponse.setResultsPerPage(1);
		mockResponse.setTotalResults(1);
		mockResponse.setVulnerabilities(List.of(new Vulnerability()));

		ResponseEntity<NvdCveResponse> responseEntity = new ResponseEntity<>(mockResponse, HttpStatus.OK);

		when(restTemplate.exchange(anyString(), eq(HttpMethod.GET), any(HttpEntity.class), eq(NvdCveResponse.class)))
				.thenReturn(responseEntity);

		NvdCveResponse response = service.fetchCves(0, 10, vm, "uuid123", "a");

		assertNotNull(response);
		assertEquals(1, response.getTotalResults());
	}

	@Test
	void fetchCves_badRequest_returnsNull() {

		VendorModel vm = new VendorModel("Cisco", "IOS", "1.0");

		RestClientResponseException ex = new RestClientResponseException("Bad Request", 400, "Bad Request", null, null,
				null);

		when(restTemplate.exchange(anyString(), any(), any(), eq(NvdCveResponse.class))).thenThrow(ex);

		NvdCveResponse response = service.fetchCves(0, 10, vm, "uuid123", "a");

		assertNull(response);
	}

	@Test
	void fetchAllCves_success() throws IOException {

		SearchResponse searchResponse = mock(SearchResponse.class);
		SearchHits searchHits = mock(SearchHits.class);
		SearchHit hit = mock(SearchHit.class);

		Map<String, Object> source = Map.of(Constants.VENDOR, "Cisco", Constants.MODEL, "IOS", Constants.VERSION,
				"1.0");

		when(hit.getSourceAsMap()).thenReturn(source);
		when(searchHits.getHits()).thenReturn(new SearchHit[] { hit }).thenReturn(new SearchHit[] {});

		when(searchResponse.getHits()).thenReturn(searchHits);
		when(searchResponse.getScrollId()).thenReturn("scrollId");

		when(restHighLevelClient.search(any(), any())).thenReturn(searchResponse);
		when(restHighLevelClient.scroll(any(), any())).thenReturn(searchResponse);
		when(restHighLevelClient.clearScroll(any(), any())).thenReturn(null);

		Cve cve = new Cve();
		cve.setId("CVE-2024-12345");

		cve.setDescriptions(new ArrayList<>());

		CpeMatch match = new CpeMatch();
		match.setCriteria("cpe:2.3:a:cisco:ios:1.0:*:*:*:*:*:*");

		Node node = new Node();
		node.setCpeMatch(List.of(match));

		Configurations config = new Configurations();
		config.setNodes(List.of(node));

		cve.setConfigurations(List.of(config));

		Description desc = new Description();
		desc.setLang(Constants.EN);
		desc.setValue("CWE-79");

		Weaknesses weakness = new Weaknesses();
		weakness.setType(Constants.PRIMARY);
		weakness.setDescription(List.of(desc));

		cve.setWeaknesses(List.of(weakness));

		CvssDataV3 cvssDataV3 = new CvssDataV3();
		cvssDataV3.setBaseScore(9.8);
		cvssDataV3.setBaseSeverity("CRITICAL");

		CvssMetricV31 metricV31 = new CvssMetricV31();
		metricV31.setCvssData(cvssDataV3);

		Metrics metrics = new Metrics();
		metrics.setCvssMetricV31(List.of(metricV31));

		cve.setMetrics(metrics);

		Vulnerability vulnerability = new Vulnerability();
		vulnerability.setCve(cve);

		NvdCveResponse nvdResponse = new NvdCveResponse();
		nvdResponse.setResultsPerPage(1);
		nvdResponse.setTotalResults(1);
		nvdResponse.setVulnerabilities(List.of(vulnerability));

		when(restTemplate.exchange(anyString(), eq(HttpMethod.GET), any(HttpEntity.class), eq(NvdCveResponse.class)))
				.thenReturn(new ResponseEntity<>(nvdResponse, HttpStatus.OK));

		service.fetchAllCves("uuid123");

		verify(restTemplate, atLeastOnce()).exchange(anyString(), eq(HttpMethod.GET), any(HttpEntity.class),
				eq(NvdCveResponse.class));
	}

	@Test
	void mapCsvV2_success_usingReflection() throws Exception {

		CvssData cvssData = new CvssData();
		cvssData.setBaseScore(7.5);
		cvssData.setConfidentialityImpact("HIGH");
		cvssData.setIntegrityImpact("MEDIUM");
		cvssData.setAvailabilityImpact("LOW");

		CvssMetricV2 metric = new CvssMetricV2();
		metric.setCvssData(cvssData);
		metric.setBaseSeverity("HIGH");

		CveDocument doc = new CveDocument();

		Method method = NvdCveServiceImpl.class.getDeclaredMethod("mapCsvV2", CvssMetricV2.class, CveDocument.class);
		method.setAccessible(true);

		method.invoke(service, metric, doc);

		assertEquals(7.5, doc.getBaseScore());
		assertEquals("HIGH", doc.getBaseSeverity());
		assertEquals("HIGH", doc.getConfidentialityImpact());
		assertEquals("MEDIUM", doc.getIntegrityImpact());
		assertEquals("LOW", doc.getAvailabilityImpact());
	}

	@Test
	void findMaxCvssV2_success_usingReflection() throws Exception {

		CvssData data1 = new CvssData();
		data1.setBaseScore(4.3);

		CvssMetricV2 metric1 = new CvssMetricV2();
		metric1.setCvssData(data1);

		CvssData data2 = new CvssData();
		data2.setBaseScore(8.8);

		CvssMetricV2 metric2 = new CvssMetricV2();
		metric2.setCvssData(data2);

		List<CvssMetricV2> metrics = List.of(metric1, metric2);

		Method method = NvdCveServiceImpl.class.getDeclaredMethod("findMaxCvssV2", List.class);
		method.setAccessible(true);

		CvssMax result = (CvssMax) method.invoke(service, metrics);

		assertNotNull(result);
		assertEquals(8.8, result.getScore());
		assertEquals(metric2, result.getV2());
	}

	@Test
	void fetchCves_restClientException_returnsNull() {

		VendorModel vm = new VendorModel("cisco", "ios", "1.0");

		when(restTemplate.exchange(anyString(), eq(HttpMethod.GET), any(HttpEntity.class), eq(NvdCveResponse.class)))
				.thenThrow(new RestClientException("Connection timeout"));

		NvdCveResponse response = service.fetchCves(0, 10, vm, "uuid123", "PRODUCT");

		assertNull(response);

		verify(restTemplate).exchange(anyString(), eq(HttpMethod.GET), any(HttpEntity.class), eq(NvdCveResponse.class));
	}
	
	

}
