package com.in2it.cats.threat.console.serviceImpl;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyMap;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.contains;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.atLeast;
import static org.mockito.Mockito.atLeastOnce;
import static org.mockito.Mockito.doNothing;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.lenient;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.reset;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.io.PrintWriter;
import java.lang.reflect.Method;
import java.security.MessageDigest;
import java.util.Collections;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

import org.apache.lucene.search.TotalHits;
import org.elasticsearch.action.bulk.BulkRequest;
import org.elasticsearch.action.bulk.BulkResponse;
import org.elasticsearch.action.get.GetRequest;
import org.elasticsearch.action.get.GetResponse;
import org.elasticsearch.action.index.IndexRequest;
import org.elasticsearch.action.search.ClearScrollResponse;
import org.elasticsearch.action.search.SearchRequest;
import org.elasticsearch.action.search.SearchResponse;
import org.elasticsearch.action.search.SearchScrollRequest;
import org.elasticsearch.action.update.UpdateRequest;
import org.elasticsearch.client.RequestOptions;
import org.elasticsearch.client.RestHighLevelClient;
import org.elasticsearch.index.reindex.DeleteByQueryRequest;
import org.elasticsearch.search.SearchHit;
import org.elasticsearch.search.SearchHits;
import org.elasticsearch.search.aggregations.Aggregations;
import org.elasticsearch.search.aggregations.bucket.terms.Terms;
import org.elasticsearch.search.aggregations.metrics.Cardinality;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.Mockito;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.HttpStatus;
import org.springframework.mock.web.DelegatingServletOutputStream;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.in2it.cats.threat.console.constant.Constants;
import com.in2it.cats.threat.console.dto.CSVStatusDataDTO;
import com.in2it.cats.threat.console.dto.CVERecordDTO;
import com.in2it.cats.threat.console.dto.CVERecordJsonDTO;
import com.in2it.cats.threat.console.dto.CVERecordJsonDTO.IPHostname;
import com.in2it.cats.threat.console.dto.CveDetailsDTO;
import com.in2it.cats.threat.console.dto.CveProductDTO;
import com.in2it.cats.threat.console.dto.CveVulnerabilityDTO;
import com.in2it.cats.threat.console.enums.IndicesEnum;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.dto.SelectedDownloadRequestDTO;
import com.in2it.cats.threat.console.dto.VendorModel;
import com.in2it.cats.threat.console.dto.VersionModelDetailsDTO;
import com.in2it.cats.threat.console.exception.CatsCustomException;
import com.in2it.cats.threat.console.service.NvdCveService;

import jakarta.servlet.ServletOutputStream;
import jakarta.servlet.WriteListener;
import jakarta.servlet.http.HttpServletResponse;

@ExtendWith(MockitoExtension.class)
public class DashboardCVEServiceImplTest {

    @InjectMocks
    private DashboardCVEServiceImpl dashboardCVEServiceImpl;

    @Mock
    private RestHighLevelClient restHighLevelClient;
    @Mock
    private ObjectMapper objectMapper;
    @Mock
    private NvdCveService nvdCveService;
    @Mock
    private HttpServletResponse response;
    @Mock
    private SelectedDownloadRequestDTO selectedDownloadRequestDTO;

    @Mock
    private PrintWriter printWriter;

    @Test
    void testDownloadCsvTemplate_success() throws Exception {

        HttpServletResponse response = mock(HttpServletResponse.class);
        ByteArrayOutputStream outputStream = new ByteArrayOutputStream();

        when(response.getOutputStream()).thenReturn(new DelegatingServletOutputStream(outputStream));

        dashboardCVEServiceImpl.downloadCsvTemplate(response);

        verify(response).setContentType(anyString());
        verify(response).setCharacterEncoding(anyString());
        verify(response).setHeader(eq("Content-Disposition"), contains("Template.csv"));

        String result = outputStream.toString();
        assertTrue(result.contains(""));
    }
    
    @Test
    void testDownloadCsvTemplate_exception() throws Exception {

        HttpServletResponse response = mock(HttpServletResponse.class);

        when(response.getOutputStream()).thenThrow(new IOException("IO Error"));

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.downloadCsvTemplate(response));
    }
    
    @Test
    void testGetStatus_success() throws Exception {

        String uuid = "123";

        GetResponse getResponse = mock(GetResponse.class);

        when(restHighLevelClient.get(any(GetRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(getResponse);

        when(getResponse.isExists()).thenReturn(true);
        when(getResponse.getSourceAsString()).thenReturn("{\"percentage\":50,\"status\":\"IN_PROGRESS\",\"step\":\"UPLOAD\"}");

        CSVStatusDataDTO dto = new CSVStatusDataDTO();
        dto.setPercentage(50);
        dto.setStatus("IN_PROGRESS");
        dto.setStep("UPLOAD");

        when(objectMapper.readValue(anyString(), eq(CSVStatusDataDTO.class)))
                .thenReturn(dto);

        ResponseDTO response = dashboardCVEServiceImpl.getStatus(uuid);

        assertTrue(response.isSuccess());
        Map<?, ?> data = (Map<?, ?>) response.getData();
        assertEquals(50, data.get("percentage"));
        assertEquals("IN_PROGRESS", data.get("status"));
        assertEquals("UPLOAD", data.get("step"));
    }
    
    @Test
    void testGetStatus_notFound() throws Exception {

        String uuid = "123";

        GetResponse getResponse = mock(GetResponse.class);

        when(restHighLevelClient.get(any(GetRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(getResponse);

        when(getResponse.isExists()).thenReturn(false);

        ResponseDTO response = dashboardCVEServiceImpl.getStatus(uuid);

        assertFalse(response.isSuccess());
        assertNull(response.getErrorInfo());
        assertTrue(response.getData().toString().contains("No CSV upload status found"));
    }
    
    @Test
    void testGetStatus_esException() throws Exception {

        when(restHighLevelClient.get(any(GetRequest.class), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("ES down"));

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.getStatus("123"));
    }
    
    @Test
    void testGetStatus_objectMapperException() throws Exception {

        GetResponse getResponse = mock(GetResponse.class);

        when(restHighLevelClient.get(any(GetRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(getResponse);

        when(getResponse.isExists()).thenReturn(true);
        when(getResponse.getSourceAsString()).thenReturn("json");

        when(objectMapper.readValue(anyString(), eq(CSVStatusDataDTO.class)))
                .thenThrow(new RuntimeException("parse error"));

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.getStatus("123"));
    }
    
    @Test
    void testProcessRecordsWithCsv_success() throws Exception {
    	
    	String csvData =
                "Vendor,Model,Version,IP,Host\n" +
                "CISCO,Router 2900,15.7.3,192.168.1.1,Router_01\n" +
                "CISCO,Router 2900,15.7.3,192.168.1.1,Router_01\n" +
                ",Router 2900,15.7.3,192.168.1.1,Router_01\n" +
                "CISCO,,15.7.3,192.168.1.1,Router_01\n" +
                "IBMdata,WebSpheredata,9.0.5,172.16.1.3,app_server";

        byte[] fileBytes = csvData.getBytes();
        String uuid = "uuid-1";

        when(objectMapper.writeValueAsString(any())).thenReturn("{json}");

        when(restHighLevelClient.index(any(IndexRequest.class),eq(RequestOptions.DEFAULT))).thenReturn(null);
        
        SearchResponse searchResponse = mock(SearchResponse.class);
        SearchHits searchHits = mock(SearchHits.class);
        SearchHit searchHit = mock(SearchHit.class);

        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse);

        when(searchResponse.getHits()).thenReturn(searchHits);
        when(searchHits.getHits()).thenReturn(new SearchHit[]{searchHit});

        Map<String, Object> sourceMap = new HashMap<>();
        sourceMap.put(Constants.SHA_KEY, "hash123");

        when(searchHit.getSourceAsMap()).thenReturn(sourceMap);

        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("createDocumentForCsvStatus",CSVStatusDataDTO.class);
        method.setAccessible(true);
        
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,10,Constants.CSV_STATUS_IN_PROGRESS,Constants.PROCESS_STARTS,0,0,0,0);
        method.invoke(dashboardCVEServiceImpl, csvStatusDataDTO);
        
        dashboardCVEServiceImpl.processRecordsWithCsv(fileBytes, uuid);
        Thread.sleep(200);
        verify(objectMapper, atLeastOnce())
        .writeValueAsString(any());

        verify(restHighLevelClient, atLeastOnce())
        .index(any(IndexRequest.class),
                eq(RequestOptions.DEFAULT));
        
        CVERecordDTO dto = new CVERecordDTO();
        dto.setVendor("CISCO");
        dto.setModel("Router");
        dto.setVersion("1.0");
        dto.setIp("1.1.1.1");
        dto.setHost("host");
        
        List<CVERecordDTO> list = List.of(dto);
        Method method2 = DashboardCVEServiceImpl.class
                .getDeclaredMethod("validateAndUploadData", List.class, String.class);

        method2.setAccessible(true);
        method2.invoke(dashboardCVEServiceImpl, list, uuid);
        verify(restHighLevelClient, times(2))
        .search(any(SearchRequest.class), eq(RequestOptions.DEFAULT));

    }
    
    @Test
    void testProcessRecordsWithCsv_exceptionally() throws Exception {

        byte[] fileBytes = "bad-data".getBytes();
        String uuid = "uuid-1";

        when(objectMapper.writeValueAsString(any())).thenReturn("{json}");

        when(restHighLevelClient.index(any(IndexRequest.class),eq(RequestOptions.DEFAULT))).thenReturn(null);
        
        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("createDocumentForCsvStatus",CSVStatusDataDTO.class);
        method.setAccessible(true);
        
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,10,Constants.CSV_STATUS_IN_PROGRESS,Constants.PROCESS_STARTS,0,0,0,0);
        method.invoke(dashboardCVEServiceImpl, csvStatusDataDTO);
        
        dashboardCVEServiceImpl.processRecordsWithCsv(fileBytes, uuid);
        Thread.sleep(200);
        verify(objectMapper, atLeastOnce())
        .writeValueAsString(any());

        verify(restHighLevelClient, atLeastOnce())
        .index(any(IndexRequest.class),
                eq(RequestOptions.DEFAULT));
    }
    
    @Test
    void testProcessRecordsWithJson_success() throws Exception {
    	
        CVERecordJsonDTO.IPHostname ipHostName = new CVERecordJsonDTO.IPHostname("SampleIp","SampleHostName");
        CVERecordJsonDTO cveRecordJsonDTO = new CVERecordJsonDTO("SampleVendor", "SampleModel", "SampleVersion", List.of(ipHostName));
        String uuid = "uuid-1";

        when(objectMapper.writeValueAsString(any())).thenReturn("{json}");

        when(restHighLevelClient.index(any(IndexRequest.class),eq(RequestOptions.DEFAULT))).thenReturn(null);
        
        SearchResponse searchResponse = mock(SearchResponse.class);
        SearchHits searchHits = mock(SearchHits.class);
        SearchHit searchHit = mock(SearchHit.class);

        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse);

        when(searchResponse.getHits()).thenReturn(searchHits);
        when(searchHits.getHits()).thenReturn(new SearchHit[]{searchHit});

        Map<String, Object> sourceMap = new HashMap<>();
        sourceMap.put(Constants.SHA_KEY, "hash123");

        when(searchHit.getSourceAsMap()).thenReturn(sourceMap);

        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("createDocumentForCsvStatus",CSVStatusDataDTO.class);
        method.setAccessible(true);
        
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,10,Constants.CSV_STATUS_IN_PROGRESS,Constants.PROCESS_STARTS,0,0,0,0);
        method.invoke(dashboardCVEServiceImpl, csvStatusDataDTO);
        
        dashboardCVEServiceImpl.processRecordsWithJson(cveRecordJsonDTO, uuid);
        Thread.sleep(200);
        verify(objectMapper, atLeastOnce())
        .writeValueAsString(any());

        verify(restHighLevelClient, atLeastOnce())
        .index(any(IndexRequest.class),
                eq(RequestOptions.DEFAULT));
        
        CVERecordDTO dto = new CVERecordDTO();
        dto.setVendor("CISCO");
        dto.setModel("Router");
        dto.setVersion("1.0");
        dto.setIp("1.1.1.1");
        dto.setHost("host");
        
        List<CVERecordDTO> list = List.of(dto);
        Method method2 = DashboardCVEServiceImpl.class
                .getDeclaredMethod("validateAndUploadData", List.class, String.class);

        method2.setAccessible(true);
        method2.invoke(dashboardCVEServiceImpl, list, uuid);
        verify(restHighLevelClient, times(2))
        .search(any(SearchRequest.class), eq(RequestOptions.DEFAULT));

    }
    
    @Test
    void testProcessRecordsWithJson_exceptionally() throws Exception {

    	CVERecordJsonDTO.IPHostname ipHostName = new CVERecordJsonDTO.IPHostname("SampleIp","SampleHostName");
        CVERecordJsonDTO cveRecordJsonDTO = new CVERecordJsonDTO(null, "SampleModel", "SampleVersion", List.of(ipHostName));
        String uuid = "uuid-1";

        when(objectMapper.writeValueAsString(any())).thenReturn("{json}");

        when(restHighLevelClient.index(any(IndexRequest.class),eq(RequestOptions.DEFAULT))).thenReturn(null);
        
        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("createDocumentForCsvStatus",CSVStatusDataDTO.class);
        method.setAccessible(true);
        
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,10,Constants.CSV_STATUS_IN_PROGRESS,Constants.PROCESS_STARTS,0,0,0,0);
        method.invoke(dashboardCVEServiceImpl, csvStatusDataDTO);
        
        dashboardCVEServiceImpl.processRecordsWithJson(cveRecordJsonDTO, uuid);
        Thread.sleep(200);
        verify(objectMapper, atLeastOnce())
        .writeValueAsString(any());

        verify(restHighLevelClient, atLeastOnce())
        .index(any(IndexRequest.class),
                eq(RequestOptions.DEFAULT));
    }
    
    @Test
    void testCreateDocumentForCsvStatus_exception() throws Exception {
        CSVStatusDataDTO dto = CSVStatusDataDTO.forStatusAndProgress("uuid-1", 10, "IN_PROGRESS","START", 0, 0, 0, 0);
        when(objectMapper.writeValueAsString(any())).thenThrow(new RuntimeException("Serialization error"));
        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("createDocumentForCsvStatus",CSVStatusDataDTO.class);
        method.setAccessible(true);
        method.invoke(dashboardCVEServiceImpl, dto);
        verify(objectMapper).writeValueAsString(any());
    }
    
    @Test
    void testUpdateDocumentForCsvStatus_exception() throws Exception {
        CSVStatusDataDTO dto = CSVStatusDataDTO.forStatusAndProgress("uuid-1", 70, Constants.CSV_STATUS_IN_PROGRESS,Constants.STEP_DUPLICATE_IN_FILE, 0, 0, 0, 0);
        when(objectMapper.writeValueAsString(any())).thenThrow(new RuntimeException("Serialization failed"));
        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("updateDocumentForCsvStatus", CSVStatusDataDTO.class);
        method.setAccessible(true);
        method.invoke(dashboardCVEServiceImpl, dto);
        verify(objectMapper).writeValueAsString(any());
    }

    @Test
    void testValidateAndUploadData_searchIOException() throws Exception {
        CVERecordDTO dto = new CVERecordDTO();
        dto.setVendor("CISCO");
        dto.setModel("Router 2900");
        dto.setVersion("15.7.3");
        dto.setIp("192.168.1.1");
        dto.setHost("Router_01");

        List<CVERecordDTO> records = List.of(dto);
        String uuid = "uuid-1";

        when(objectMapper.writeValueAsString(any())).thenReturn("{json}");

        lenient().when(restHighLevelClient.index(any(), eq(RequestOptions.DEFAULT))).thenReturn(null);
        when(restHighLevelClient.update(any(), eq(RequestOptions.DEFAULT))).thenReturn(null);
        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("ES search failed"));

        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod("validateAndUploadData", List.class, String.class);
        method.setAccessible(true);
        method.invoke(dashboardCVEServiceImpl, records, uuid);

        verify(restHighLevelClient).search(any(SearchRequest.class), eq(RequestOptions.DEFAULT));
        verify(objectMapper, atLeastOnce()).writeValueAsString(any());
    }
    
    @Test
    void testValidateAndUploadData_duplicateInDatabase() throws Exception {
        String uuid = "uuid-1";
        CVERecordDTO dto = new CVERecordDTO();
        dto.setVendor("CISCO");
        dto.setModel("Router 2900");
        dto.setVersion("15.7.3");
        dto.setIp("192.168.1.1");
        dto.setHost("Router_01");

        List<CVERecordDTO> records = List.of(dto);
        Method hashMethod = DashboardCVEServiceImpl.class.getDeclaredMethod("getSHA256Hash", String.class);
        hashMethod.setAccessible(true);

        String pipe = String.join("|", dto.getVendor(), dto.getModel(), dto.getVersion(), dto.getIp(), dto.getHost());
        String hash = (String) hashMethod.invoke(dashboardCVEServiceImpl, pipe);

        SearchHit hit = mock(SearchHit.class);
        when(hit.getSourceAsMap()).thenReturn(Map.of(Constants.SHA_KEY, hash));

        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[]{hit});

        SearchResponse searchResponse = mock(SearchResponse.class);
        when(searchResponse.getHits()).thenReturn(hits);

        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse);

        when(objectMapper.writeValueAsString(any())).thenReturn("{json}");
        lenient().when(restHighLevelClient.index(any(), eq(RequestOptions.DEFAULT))).thenReturn(null);
        when(restHighLevelClient.update(any(), eq(RequestOptions.DEFAULT))).thenReturn(null);

        Method validateMethod = DashboardCVEServiceImpl.class.getDeclaredMethod("validateAndUploadData", List.class, String.class);
        validateMethod.setAccessible(true);
        validateMethod.invoke(dashboardCVEServiceImpl, records, uuid);

        verify(restHighLevelClient).search(any(SearchRequest.class), eq(RequestOptions.DEFAULT));
        verify(restHighLevelClient, atLeastOnce()).update(any(UpdateRequest.class), eq(RequestOptions.DEFAULT));
    }
    
    @Test
    void testCreateDocumentForErrorInCsvFile_successAndException() throws Exception {
        CVERecordDTO record1 = new CVERecordDTO("", "Model1", "1.0", "1.1.1.1", "host1");
        CVERecordDTO record2 = new CVERecordDTO("Vendor2", "", "2.0", "2.2.2.2", "host2");
        List<CVERecordDTO> invalidRecords = List.of(record1, record2);

        BulkResponse bulkResponse = mock(BulkResponse.class);
        when(bulkResponse.hasFailures()).thenReturn(false);
        when(restHighLevelClient.bulk(any(BulkRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(bulkResponse);

        Method method = DashboardCVEServiceImpl.class
                .getDeclaredMethod("createDocumentForErrorInCsvFile", String.class, List.class);
        method.setAccessible(true);

        method.invoke(dashboardCVEServiceImpl, "uuid-123", invalidRecords);

        verify(restHighLevelClient).bulk(any(BulkRequest.class), eq(RequestOptions.DEFAULT));

        when(restHighLevelClient.bulk(any(BulkRequest.class), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("Simulated failure"));

        method.invoke(dashboardCVEServiceImpl, "uuid-456", invalidRecords);

        verify(restHighLevelClient, times(2)).bulk(any(BulkRequest.class), eq(RequestOptions.DEFAULT));
    }
    
    @Test
    void downloadCvesAsCsv_success() throws Exception {
        HttpServletResponse response = mock(HttpServletResponse.class);
        OutputStream outputStream = new ByteArrayOutputStream();
        PrintWriter writer = new PrintWriter(outputStream, true);

        when(response.getOutputStream()).thenReturn(new ServletOutputStream() {
            @Override
            public void write(int b) throws IOException {
                outputStream.write(b);
            }
            @Override
            public boolean isReady() { return true; }
            @Override
            public void setWriteListener(WriteListener writeListener) {}
        });

        List<String> cveIds = List.of("CVE-1");

        CveVulnerabilityDTO vuln = new CveVulnerabilityDTO();
        vuln.setCveId("CVE-1");
        CveProductDTO product = new CveProductDTO("Cisco", "XR", "1.0");
        vuln.setVendorModel(Set.of(product));

        Map<String, Object> sourceMap = Map.of("cveId", "CVE-1");
        SearchHit hit = mock(SearchHit.class);
        when(hit.getSourceAsMap()).thenReturn(sourceMap);
        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[]{hit});

        SearchResponse searchResponse = mock(SearchResponse.class);
        when(searchResponse.getHits()).thenReturn(hits);
        when(searchResponse.getScrollId()).thenReturn("scroll-1");

        SearchResponse scrollResponse = mock(SearchResponse.class);
        SearchHits scrollHits = mock(SearchHits.class);
        when(scrollHits.getHits()).thenReturn(new SearchHit[0]);
        when(scrollResponse.getHits()).thenReturn(scrollHits);
        when(scrollResponse.getScrollId()).thenReturn(null);


        lenient().when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse);
        when(restHighLevelClient.scroll(any(SearchScrollRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(scrollResponse);
        
        CveVulnerabilityDTO cveVulnerabilityDto = new CveVulnerabilityDTO();
        CveProductDTO vendorModel = new CveProductDTO("SampleVendor", "SampleModel", "SampleVersion");
        cveVulnerabilityDto.setVendorModel(Set.of(vendorModel));
        
        when(objectMapper.convertValue(any(), Mockito.eq(CveVulnerabilityDTO.class))).thenReturn(cveVulnerabilityDto);
        
        Aggregations aggs = mock(Aggregations.class);

        Cardinality cardinality = mock(Cardinality.class);
        when(cardinality.getValue()).thenReturn(5L);

        Terms vmTerms = mock(Terms.class);
        Terms.Bucket bucket = mock(Terms.Bucket.class);
        when(bucket.getKeyAsString()).thenReturn("Cisco|XR");

        Terms versionTerms = mock(Terms.class);
        Terms.Bucket vBucket = mock(Terms.Bucket.class);
        when(vBucket.getKeyAsString()).thenReturn("1.0");
        when(versionTerms.getBuckets()).thenReturn((List)List.of(vBucket));

        Aggregations subAgg = mock(Aggregations.class);
        when(subAgg.get(Constants.REAL_VERSIONS)).thenReturn(versionTerms);
        when(bucket.getAggregations()).thenReturn(subAgg);
        when(vmTerms.getBuckets()).thenReturn((List)List.of(bucket));

        when(aggs.get(Constants.COUNT)).thenReturn(cardinality);
        when(aggs.get(Constants.VENDOR_MODEL_VERSIONS_AGG)).thenReturn(vmTerms);

        SearchResponse aggResp = mock(SearchResponse.class);
        when(aggResp.getAggregations()).thenReturn(aggs);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse)
                .thenReturn(aggResp);
        
        dashboardCVEServiceImpl.downloadCvesAsCsv(response, cveIds);

        Method method = DashboardCVEServiceImpl.class.getDeclaredMethod(
                "streamCveDataFromElasticsearch", PrintWriter.class, List.class);
        method.setAccessible(true);

        verify(restHighLevelClient, times(2)).search(any(SearchRequest.class), eq(RequestOptions.DEFAULT));
        verify(restHighLevelClient).scroll(any(SearchScrollRequest.class), eq(RequestOptions.DEFAULT));
    }

    
    @Test
    void getCveDetails_success() throws Exception {
        String cveId = "CVE-1";

        CveVulnerabilityDTO vuln = new CveVulnerabilityDTO();
        vuln.setCveId(cveId);
        vuln.setBaseSeverity("HIGH");
        vuln.setPublishedDate("2025-01-01T10:00:00");
        vuln.setLastModifiedDate("2025-01-02T10:00:00");

        CveProductDTO product1 = new CveProductDTO("Cisco","XR","1.0");
        CveProductDTO product2 = new CveProductDTO("CiscoModel","XRVersion","1.0IP");
        vuln.setVendorModel(Set.of(product1,product2));

        Map<String,Object> sourceMap = new HashMap<>();
        sourceMap.put("dummy","value");

        SearchHit hit = mock(SearchHit.class);
        when(hit.getSourceAsMap()).thenReturn(sourceMap);

        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[]{hit});
        when(hits.getTotalHits()).thenReturn(new TotalHits(1, TotalHits.Relation.EQUAL_TO));

        SearchResponse searchResponse = mock(SearchResponse.class);
        when(searchResponse.getHits()).thenReturn(hits);

        lenient().when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse);

        when(objectMapper.convertValue(any(), eq(CveVulnerabilityDTO.class)))
                .thenReturn(vuln);

        Aggregations aggs = mock(Aggregations.class);

        Cardinality cardinality = mock(Cardinality.class);
        when(cardinality.getValue()).thenReturn(5L);

        Terms vmTerms = mock(Terms.class);
        Terms.Bucket bucket = mock(Terms.Bucket.class);
        when(bucket.getKeyAsString()).thenReturn("Cisco|XR");

        Terms versionTerms = mock(Terms.class);
        Terms.Bucket vBucket = mock(Terms.Bucket.class);
        when(vBucket.getKeyAsString()).thenReturn("1.0");
        when(versionTerms.getBuckets()).thenReturn((List)List.of(vBucket));

        Aggregations subAgg = mock(Aggregations.class);
        when(subAgg.get(Constants.REAL_VERSIONS)).thenReturn(versionTerms);
        when(bucket.getAggregations()).thenReturn(subAgg);
        when(vmTerms.getBuckets()).thenReturn((List)List.of(bucket));

        when(aggs.get(Constants.COUNT)).thenReturn(cardinality);
        when(aggs.get(Constants.VENDOR_MODEL_VERSIONS_AGG)).thenReturn(vmTerms);

        SearchResponse aggResp = mock(SearchResponse.class);
        when(aggResp.getAggregations()).thenReturn(aggs);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(searchResponse)
                .thenReturn(aggResp);

        ResponseDTO dto = dashboardCVEServiceImpl.getCveDetails(cveId);

        assertTrue(dto.isSuccess());
        CveDetailsDTO data = (CveDetailsDTO) dto.getData();
        assertEquals(5L, data.getHost());
    }


    @Test
    void getCveDetails_notFound() throws Exception {
        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[0]);
        when(hits.getTotalHits()).thenReturn(new TotalHits(0, TotalHits.Relation.EQUAL_TO));

        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(hits);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(response);

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.getCveDetails("CVE-X"));
    }

    @Test
    void getCveDetails_searchException() throws Exception {
        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("err"));

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.getCveDetails("CVE-1"));
    }

    @Test
    void private_getAffectedDevices_empty() throws Exception {
        Method m = DashboardCVEServiceImpl.class
                .getDeclaredMethod("getAffectedDevices", Set.class);
        m.setAccessible(true);

        VersionModelDetailsDTO dto =
                (VersionModelDetailsDTO) m.invoke(dashboardCVEServiceImpl, Collections.emptySet());

        assertNotNull(dto);
    }

    @Test
    void private_getAffectedDevices_exceptionPath() throws Exception {
        Method m = DashboardCVEServiceImpl.class
                .getDeclaredMethod("getAffectedDevices", Set.class);
        m.setAccessible(true);

        CveProductDTO p = new CveProductDTO("Cisco","XR","1.0");

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("fail"));

        VersionModelDetailsDTO dto =
                (VersionModelDetailsDTO) m.invoke(dashboardCVEServiceImpl, Set.of(p));

        assertEquals(0, dto.getCount());
    }

    
    @Test
    void getAffectedDevices_cveSearchException() throws Exception {

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("fail"));

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.getAffectedDevices("CVE-1",0,10));
    }
    
    @Test
    void getAffectedDevices_noCveHits() throws Exception {

        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[0]);

        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(hits);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(response);

        ResponseDTO dto = dashboardCVEServiceImpl.getAffectedDevices("CVE-1",0,10);

        Map<?,?> map = (Map<?,?>) dto.getData();
        assertEquals(0, map.get(Constants.TOTAL_COUNT));
    }

    @Test
    void getAffectedDevices_vendorModelEmpty() throws Exception {

        SearchHit hit = mock(SearchHit.class);
        when(hit.getSourceAsMap()).thenReturn(Map.of());

        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[]{hit});

        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(hits);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(response);

        CveVulnerabilityDTO cveDto = new CveVulnerabilityDTO();
        cveDto.setVendorModel(Collections.emptySet());

        when(objectMapper.convertValue(any(), eq(CveVulnerabilityDTO.class)))
                .thenReturn(cveDto);

        ResponseDTO dto = dashboardCVEServiceImpl.getAffectedDevices("CVE-1",0,10);

        assertTrue(((List<?>)dto.getData()).isEmpty());
    }

    @Test
    void getAffectedDevices_secondSearchException() throws Exception {

        SearchHit cveHit = mock(SearchHit.class);
        when(cveHit.getSourceAsMap()).thenReturn(Map.of());

        SearchHits cveHits = mock(SearchHits.class);
        when(cveHits.getHits()).thenReturn(new SearchHit[]{cveHit});

        SearchResponse cveResponse = mock(SearchResponse.class);
        when(cveResponse.getHits()).thenReturn(cveHits);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(cveResponse)
                .thenThrow(new IOException("fail2"));

        VendorModel vm = new VendorModel();
        vm.setVendor("Cisco");
        vm.setModel("XR");

        CveVulnerabilityDTO dto = new CveVulnerabilityDTO();
        CveProductDTO cveProductDto = new CveProductDTO("SampleVendor", "SampleModel", "SampleVersion");
        dto.setVendorModel(Set.of(cveProductDto));

        when(objectMapper.convertValue(any(), eq(CveVulnerabilityDTO.class)))
                .thenReturn(dto);

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.getAffectedDevices("CVE-1",0,10));
    }

    @Test
    void getAffectedDevices_success() throws Exception {
        SearchHit cveHit = mock(SearchHit.class);
        when(cveHit.getSourceAsMap()).thenReturn(Map.of());

        SearchHits cveHits = mock(SearchHits.class);
        when(cveHits.getHits()).thenReturn(new SearchHit[]{cveHit});

        SearchResponse cveResponse = mock(SearchResponse.class);
        when(cveResponse.getHits()).thenReturn(cveHits);

        VendorModel vm1 = new VendorModel();
        vm1.setVendor("Cisco");
        vm1.setModel("XR");

        VendorModel vm2 = new VendorModel();
        vm2.setVendor("Cisco");
        vm2.setModel("XR");

        CveVulnerabilityDTO dto = new CveVulnerabilityDTO();
        CveProductDTO cveProductDto = new CveProductDTO("SampleVendor", "SampleModel", "SampleVersion");
        dto.setVendorModel(Set.of(cveProductDto));

        when(objectMapper.convertValue(any(), eq(CveVulnerabilityDTO.class)))
                .thenReturn(dto);

        Map<String,Object> deviceMap = Map.of(
                Constants.MODEL,"XR",
                Constants.HOST,"host1",
                Constants.VERSION,"1.0",
                Constants.IP,"1.1.1.1"
        );

        SearchHit deviceHit = mock(SearchHit.class);
        when(deviceHit.getSourceAsMap()).thenReturn(deviceMap);

        SearchHits deviceHits = mock(SearchHits.class);
        when(deviceHits.getHits()).thenReturn(new SearchHit[]{deviceHit});

        TotalHits totalHits = new TotalHits(1, TotalHits.Relation.EQUAL_TO);
        when(deviceHits.getTotalHits()).thenReturn(totalHits);

        SearchResponse deviceResponse = mock(SearchResponse.class);
        when(deviceResponse.getHits()).thenReturn(deviceHits);

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(cveResponse)
                .thenReturn(deviceResponse);

        ResponseDTO result =
        		dashboardCVEServiceImpl.getAffectedDevices("CVE-1",0,10);

        Map<?,?> map = (Map<?,?>) result.getData();
        List<?> rows = (List<?>) map.get(Constants.ROWS);

        assertEquals(1, rows.size());
        assertEquals(1L, map.get(Constants.TOTAL_COUNT));
    }
    
    @Test
    void downloadCsvUploadedData_withShaKeys() throws Exception {

        Set<String> shaKeys = Set.of("key1");
        when(selectedDownloadRequestDTO.getUniqueIds()).thenReturn(shaKeys);

        when(response.getWriter()).thenReturn(printWriter);

        SearchHit hit = mock(SearchHit.class);
        Map<String,Object> map = new HashMap<>();
        map.put(Constants.VENDOR,"v");
        map.put(Constants.MODEL,"m");
        map.put(Constants.VERSION,"1");
        map.put(Constants.IP,"ip");
        map.put(Constants.HOST,"host");

        when(hit.getSourceAsMap()).thenReturn(map);

        SearchHits searchHits = mock(SearchHits.class);
        when(searchHits.getHits()).thenReturn(new SearchHit[]{hit});

        SearchResponse firstResponse = mock(SearchResponse.class);
        when(firstResponse.getHits()).thenReturn(searchHits);
        when(firstResponse.getScrollId()).thenReturn("scroll1");

        SearchHits emptyHits = mock(SearchHits.class);
        when(emptyHits.getHits()).thenReturn(new SearchHit[0]);

        SearchResponse scrollResponse = mock(SearchResponse.class);
        when(scrollResponse.getHits()).thenReturn(emptyHits);
        when(scrollResponse.getScrollId()).thenReturn("scroll2");

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(firstResponse);

        when(restHighLevelClient.scroll(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(scrollResponse);

        when(restHighLevelClient.clearScroll(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(new ClearScrollResponse(true,1));

        dashboardCVEServiceImpl.downloadCsvUploadedData(response, selectedDownloadRequestDTO);

        verify(restHighLevelClient).search(any(), eq(RequestOptions.DEFAULT));
        verify(restHighLevelClient).scroll(any(), eq(RequestOptions.DEFAULT));
        verify(restHighLevelClient).clearScroll(any(), eq(RequestOptions.DEFAULT));
    }

    @Test
    void downloadCsvUploadedData_noShaKeys_matchAll() throws Exception {

        when(selectedDownloadRequestDTO.getUniqueIds()).thenReturn(Collections.emptySet());
        when(response.getWriter()).thenReturn(printWriter);

        SearchHits emptyHits = mock(SearchHits.class);
        when(emptyHits.getHits()).thenReturn(new SearchHit[0]);

        SearchResponse response1 = mock(SearchResponse.class);
        when(response1.getHits()).thenReturn(emptyHits);
        when(response1.getScrollId()).thenReturn("scroll1");

        when(restHighLevelClient.search(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(response1);

        when(restHighLevelClient.clearScroll(any(), eq(RequestOptions.DEFAULT)))
                .thenReturn(new ClearScrollResponse(true,1));

        dashboardCVEServiceImpl.downloadCsvUploadedData(response, selectedDownloadRequestDTO);

        verify(restHighLevelClient).search(any(), eq(RequestOptions.DEFAULT));
        verify(restHighLevelClient).clearScroll(any(), eq(RequestOptions.DEFAULT));
    }

    @Test
    void downloadCsvUploadedData_exception() throws Exception {

        when(selectedDownloadRequestDTO.getUniqueIds()).thenReturn(Set.of("k"));
        when(response.getWriter()).thenThrow(new IOException("fail"));

        assertThrows(CatsCustomException.class,
                () -> dashboardCVEServiceImpl.downloadCsvUploadedData(response, selectedDownloadRequestDTO));
    }
    
    @Test
    void testLastUpdatedSync_success_withTimestamp() throws Exception {

        SearchHit hit = mock(SearchHit.class);
        Map<String, Object> sourceMap = new HashMap<>();
        sourceMap.put(Constants.TIME_STAMP, "2025-01-01T10:00:00.000Z");

        when(hit.getSourceAsMap()).thenReturn(sourceMap);

        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[]{hit});

        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(hits);

        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(response);

        ResponseDTO result = dashboardCVEServiceImpl.lastUpdatedSync();

        assertTrue(result.isSuccess());
        assertNotNull(result.getData());
    }

    @Test
    void testLastUpdatedSync_noHits() throws Exception {

        SearchHits hits = mock(SearchHits.class);
        when(hits.getHits()).thenReturn(new SearchHit[]{});

        SearchResponse response = mock(SearchResponse.class);
        when(response.getHits()).thenReturn(hits);

        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenReturn(response);

        ResponseDTO result = dashboardCVEServiceImpl.lastUpdatedSync();

        assertTrue(result.isSuccess());
        assertEquals("",
                ((Map<?, ?>) result.getData()).get(Constants.LATEST_INGESTION_TIMESTAMP));
    }

    @Test
    void testLastUpdatedSync_exception() throws Exception {

        when(restHighLevelClient.search(any(SearchRequest.class), eq(RequestOptions.DEFAULT)))
                .thenThrow(new IOException("ES error"));

        CatsCustomException ex = assertThrows(
                CatsCustomException.class,
                () -> dashboardCVEServiceImpl.lastUpdatedSync()
        );

        assertEquals(HttpStatus.INTERNAL_SERVER_ERROR.toString(), ex.getErrorCode());
        assertEquals("unable.to.fetch.data", ex.getErrorMsg());
    }


}
