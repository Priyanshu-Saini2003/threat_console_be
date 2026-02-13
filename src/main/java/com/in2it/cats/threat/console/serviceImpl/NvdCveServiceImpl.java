package com.in2it.cats.threat.console.serviceImpl;



import java.io.IOException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import java.util.Set;
import java.util.stream.Stream;

import org.elasticsearch.action.bulk.BulkRequest;
import org.elasticsearch.action.index.IndexRequest;
import org.elasticsearch.action.search.ClearScrollRequest;
import org.elasticsearch.action.search.SearchRequest;
import org.elasticsearch.action.search.SearchResponse;
import org.elasticsearch.action.search.SearchScrollRequest;
import org.elasticsearch.action.update.UpdateRequest;
import org.elasticsearch.client.RequestOptions;
import org.elasticsearch.client.RestHighLevelClient;
import org.elasticsearch.core.TimeValue;
import org.elasticsearch.index.query.QueryBuilders;
import org.elasticsearch.search.Scroll;
import org.elasticsearch.search.SearchHit;
import org.elasticsearch.search.builder.SearchSourceBuilder;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpEntity;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpMethod;
import org.springframework.http.HttpStatus;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClientException;
import org.springframework.web.client.RestClientResponseException;
import org.springframework.web.client.RestTemplate;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.in2it.cats.threat.console.configuration.UUIDUtils;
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
import com.in2it.cats.threat.console.dto.Node;
import com.in2it.cats.threat.console.dto.NvdCveResponse;
import com.in2it.cats.threat.console.dto.VendorModel;
import com.in2it.cats.threat.console.dto.Vulnerability;
import com.in2it.cats.threat.console.enums.IndicesEnum;
import com.in2it.cats.threat.console.exception.CatsCustomException;
import com.in2it.cats.threat.console.exception.ElasticCustomException;
import com.in2it.cats.threat.console.service.NvdCveService;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;

@Service
@RequiredArgsConstructor
@Slf4j
public class NvdCveServiceImpl implements NvdCveService {


	private final List<String> APPLICATION_TYPE = List.of("a","o","h");

	private final RestHighLevelClient restHighLevelClient;
	private final ObjectMapper objectMapper;
	@Value("${nvd.api.url}")
	private String nvdApiUrl;
	@Value("${api.key}")
	private String apiKey;

	private final RestTemplate restTemplate;


   

  

	public NvdCveResponse fetchCves(int startIndex, int resultsPerPage, VendorModel vm, String uuId, String type) {

			HttpHeaders headers = new HttpHeaders();
			headers.setAccept(List.of(MediaType.APPLICATION_JSON));

			headers.set(Constants.API_KEY, apiKey);

			HttpEntity<Void> entity = new HttpEntity<>(headers);

			String url = nvdApiUrl + Constants.CPE_NAME + normalizeCpeName(vm, uuId,type) + Constants.START_INDEX + startIndex
					+ Constants.RESULTS_PER_PAGE + resultsPerPage;


		try {
			ResponseEntity<NvdCveResponse> response =
					restTemplate.exchange(url, HttpMethod.GET, entity, NvdCveResponse.class);

			if (response.getStatusCode().is2xxSuccessful()) {
				return response.getBody();
			}

		} catch (RestClientResponseException ex) {

			HttpStatusCode status = ex.getStatusCode();

			log.error("NVD API failed. Status: {}, Body: {}",
					status,
					ex.getResponseBodyAsString());

			if (status.value() == 400) {
				return null;
			}

		} catch (RestClientException ex) {
			log.error("NVD API call error (non-HTTP) {}", ex);
			return null;
		}
		 return null;
	}

	private String normalizeCpeName(VendorModel vm, String uuId, String type) {

		String vendor = vm.getVendor().toLowerCase().trim();
		String model = vm.getModel().toLowerCase().trim();

		if (vm.getVersion() != null && !vm.getVersion().isBlank()) {
			return "cpe:2.3:"+type+":" + vendor + ":" + model + ":" + vm.getVersion().trim();
		}
		return "cpe:2.3:"+type+":" + vendor + ":" + model + ":" + uuId;
	}

	public void fetchAllCves(String uuId) {

		int pageSize = 2000;
		Set<VendorModel> vendorModels = fetchVendorDeviceDetails(uuId);
		for (VendorModel vm : vendorModels) {
			APPLICATION_TYPE.forEach(type -> {
				int startIndex = 0;
				while (true) {
					NvdCveResponse response = fetchCves(startIndex, pageSize, vm, uuId, type);

					if (response == null || response.getVulnerabilities() == null) {
						break;
					}

					processPage(response.getVulnerabilities());

					startIndex += response.getResultsPerPage();

					if (startIndex >= response.getTotalResults()) {
						break;
					}
				}
			});


		}

	}

	private void processPage(List<Vulnerability> vulnerabilities) {

		List<CveDocument> docs = new ArrayList<>();
		Set<String> cveIds = new HashSet<>();
		long millis = System.currentTimeMillis();
		Instant instant = Instant.ofEpochMilli(millis);
		String isoTime = instant.toString();
		
		for (Vulnerability v : vulnerabilities) {
			CveDocument cveDocument = mapToCveDocument(v.getCve());
			cveDocument.setTimestamp(isoTime);
			docs.add(cveDocument);
			cveIds.add(cveDocument.getCveId());
		}


		Map<String, Map<String, String>> existingCves = fetchExistingCves(cveIds);

		BulkRequest bulk = new BulkRequest();

		for (CveDocument doc : docs) {

			Map<String, String> existing = existingCves.get(doc.getCveId());
			
			if (existing == null) {
				bulk.add(new IndexRequest(IndicesEnum.CVE_VULNERABILITIES.getValue()).id(UUIDUtils.generateId())
						.source(objectMapper.convertValue(doc, Map.class)));
				
			}
			else if (!Objects.equals( existing.get(Constants.LAST_MODIFIED_DATE), doc.getLastModifiedDate())) {
				bulk.add(new UpdateRequest(IndicesEnum.CVE_VULNERABILITIES.getValue(),existing.get(Constants.ES_ID))
						.doc(objectMapper.convertValue(doc, Map.class)));
			}
		}

		if (bulk.numberOfActions() > 0) {
			try {
				restHighLevelClient.bulk(bulk, RequestOptions.DEFAULT);
			} catch (IOException e) {
				throw new ElasticCustomException(e, HttpStatus.BAD_REQUEST.toString(), "connection.error");
			}
		}
	}

	private Map<String, Map<String, String>> fetchExistingCves(Set<String> cveIds) {

		SearchRequest request = new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());
		SearchSourceBuilder source = new SearchSourceBuilder();

		source.query(QueryBuilders.termsQuery(Constants.CVE_ID, cveIds));
		source.size(cveIds.size());
		source.fetchSource(new String[] { Constants.CVE_ID, Constants.LAST_MODIFIED_DATE }, null);

		request.source(source);

		SearchResponse response;
		try {
			response = restHighLevelClient.search(request, RequestOptions.DEFAULT);
		} catch (IOException e) {
			throw new ElasticCustomException(e, HttpStatus.BAD_REQUEST.toString(), "connection.error");
		}
		Map<String, Map<String, String>> result = new HashMap<>();

		for (SearchHit hit : response.getHits().getHits()) {
			Map<String, Object> src = hit.getSourceAsMap();

			Map<String, String> value = new HashMap<>();
			value.put(Constants.ES_ID, hit.getId());
			value.put(Constants.LAST_MODIFIED_DATE, (String) src.get(Constants.LAST_MODIFIED_DATE));

			result.put((String) src.get(Constants.CVE_ID), value);
		}

		return result;
	}

	private Set<VendorModel> fetchVendorDeviceDetails(String uuId) {

		Set<VendorModel> result = new HashSet<>();

		final Scroll scroll = new Scroll(TimeValue.timeValueMinutes(2));

		SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue());
		searchRequest.scroll(scroll);

		SearchSourceBuilder source = new SearchSourceBuilder();
		source.query(QueryBuilders.termQuery(Constants.UUID,uuId));
		source.size(500);
		source.fetchSource(new String[] { Constants.VENDOR, Constants.MODEL, Constants.VERSION }, null);

		searchRequest.source(source);

		SearchResponse searchResponse;
		try {
			searchResponse = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
		} catch (IOException e) {
			throw new ElasticCustomException(e, HttpStatus.BAD_REQUEST.toString(), "connection.error");
		}

		String scrollId = searchResponse.getScrollId();
		SearchHit[] hits = searchResponse.getHits().getHits();

		while (hits != null && hits.length > 0) {

			for (SearchHit hit : hits) {
				Map<String, Object> src = hit.getSourceAsMap();

				String vendor = (String) src.get(Constants.VENDOR);
				String model = (String) src.get(Constants.MODEL);
				String version = (String) src.get(Constants.VERSION);

				if (vendor == null || model == null)
					continue;

				VendorModel vm = new VendorModel(vendor, model, version);
				result.add(vm);
			}

			SearchScrollRequest scrollRequest = new SearchScrollRequest(scrollId);
			scrollRequest.scroll(scroll);

			try {
				searchResponse = restHighLevelClient.scroll(scrollRequest, RequestOptions.DEFAULT);
			} catch (IOException e) {
				throw new ElasticCustomException(e, HttpStatus.BAD_REQUEST.toString(), "connection.error");
			}

			scrollId = searchResponse.getScrollId();
			hits = searchResponse.getHits().getHits();
		}

		ClearScrollRequest clearScrollRequest = new ClearScrollRequest();
		clearScrollRequest.addScrollId(scrollId);
		try {
			restHighLevelClient.clearScroll(clearScrollRequest, RequestOptions.DEFAULT);
		} catch (IOException ex) {
			throw new CatsCustomException(new IllegalArgumentException("Error vendormodel data: " + ex.getMessage()),
					HttpStatus.INTERNAL_SERVER_ERROR.toString(), "error.vendormodel.data");
		}

		return result;
	}

	private CveDocument mapToCveDocument(Cve cve) {

		CveDocument doc = new CveDocument();

		doc.setCveId(cve.getId());
		doc.setPublishedDate(cve.getPublished());
		doc.setLastModifiedDate(cve.getLastModified());
		doc.setVulnStatus(cve.getVulnStatus());
		doc.setDescription(cve.getDescriptions().stream().filter(d -> Constants.EN.equals(d.getLang()))
				.map(Description::getValue).findFirst().orElse(null));

		extractMaxCvss(cve, doc);
		extractCwe(cve, doc);
		extractCpe(cve, doc);

		return doc;
	}

	private void extractCpe(Cve cve, CveDocument doc) {

		if (cve.getConfigurations() == null)
			return;
       
		for (Configurations config : cve.getConfigurations()) {

			if (config.getNodes() == null)
				continue;

			for (Node node : config.getNodes()) {

				if (node.getCpeMatch() == null)
					continue;

				for (CpeMatch match : node.getCpeMatch()) {

					String criteria = match.getCriteria();
					if (criteria == null)
						continue;

//					doc.getCriteria().add(criteria);

					String[] parts = criteria.split(":");

					if (parts.length <= 5)
						continue;

					String vendor = parts[3];
					String product = parts[4];
					String version = parts[5];

//					doc.getVendors().add(vendor);
//					doc.getModels().add(product);
//					doc.getAffectedVersion().add(version);
					VendorModel vm = new VendorModel(vendor, product, version);
					doc.getVendorModel().add(vm);
				}
			}
		}
	}

	private void extractCwe(Cve cve, CveDocument doc) {

		if (cve.getWeaknesses() == null)
			return;

		cve.getWeaknesses().stream().filter(w -> Constants.PRIMARY.equalsIgnoreCase(w.getType()))
				.flatMap(w -> w.getDescription().stream()).filter(d -> Constants.EN.equals(d.getLang()))
				.map(Description::getValue).findFirst().ifPresent(doc::setCwe);
	}

	private void extractMaxCvss(Cve cve, CveDocument doc) {

		if (cve.getMetrics() == null)
			return;

		CvssMax maxV2 = findMaxCvssV2(cve.getMetrics().getCvssMetricV2());
		CvssMax maxV30 = findMaxCsvV3(cve.getMetrics().getCvssMetricV30());
		CvssMax maxV31 = findMaxCsvV3(cve.getMetrics().getCvssMetricV31());

		CvssMax cvssMax = Stream.of(maxV2, maxV30, maxV31).filter(m -> m != null && m.getScore() > 0.0)
				.max(Comparator.comparing(CvssMax::getScore)).orElse(null);

		if (cvssMax == null)
			return;

		if (cvssMax.getV3() != null) {
			mapCsvV3(cvssMax.getV3(), doc);
		} else if (cvssMax.getV2() != null) {
			mapCsvV2(cvssMax.getV2(), doc);
		}
	}

	private CvssMax findMaxCvssV2(List<CvssMetricV2> list) {

		if (list == null || list.isEmpty()) {
			return null;
		}

		return list.stream().filter(m -> m.getCvssData() != null).filter(m -> m.getCvssData().getBaseScore() > 0.0)
				.max(Comparator.comparing(m -> m.getCvssData().getBaseScore())).map(m -> {
					CvssMax max = new CvssMax();
					max.setScore(m.getCvssData().getBaseScore());
					max.setV2(m);
					return max;
				}).orElse(null);
	}

	private CvssMax findMaxCsvV3(List<CvssMetricV31> list) {

		if (list == null || list.isEmpty())
			return null;

		return list.stream().map(m -> m.getCvssData()).filter(d -> d != null && d.getBaseScore() != 0.0)
				.max(Comparator.comparing(CvssDataV3::getBaseScore)).map(d -> {
					CvssMax m = new CvssMax();
					m.setScore(d.getBaseScore());
					m.setV3(d);
					return m;
				}).orElse(null);
	}

	private void mapCsvV3(CvssDataV3 d, CveDocument doc) {

		doc.setBaseScore(d.getBaseScore());
		doc.setBaseSeverity(d.getBaseSeverity());
		doc.setAttackVector(d.getAttackVector());
		doc.setAttackComplexity(d.getAttackComplexity());
		doc.setPrivilegesRequired(d.getPrivilegesRequired());
		doc.setUserInteraction(d.getUserInteraction());
		doc.setScope(d.getScope());
		doc.setConfidentialityImpact(d.getConfidentialityImpact());
		doc.setIntegrityImpact(d.getIntegrityImpact());
		doc.setAvailabilityImpact(d.getAvailabilityImpact());
	}

	private void mapCsvV2(CvssMetricV2 metric, CveDocument doc) {

		if (metric == null || metric.getCvssData() == null) {
			return;
		}

		CvssData d = metric.getCvssData();
		doc.setBaseScore(d.getBaseScore());
		doc.setBaseSeverity(metric.getBaseSeverity());
		doc.setConfidentialityImpact(d.getConfidentialityImpact());
		doc.setIntegrityImpact(d.getIntegrityImpact());
		doc.setAvailabilityImpact(d.getAvailabilityImpact());
	}

}
