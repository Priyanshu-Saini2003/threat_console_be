package com.in2it.cats.threat.console.serviceImpl;
import java.io.BufferedReader;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStreamReader;
import java.io.OutputStream;
import java.io.OutputStreamWriter;
import java.io.PrintWriter;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.time.LocalDate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collections;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CompletableFuture;
import java.util.stream.Collectors;

import org.apache.commons.collections4.map.CaseInsensitiveMap;
import org.apache.commons.lang3.StringUtils;
import org.apache.lucene.search.TotalHits;
import org.elasticsearch.action.bulk.BulkRequest;
import org.elasticsearch.action.bulk.BulkResponse;
import org.elasticsearch.action.get.GetRequest;
import org.elasticsearch.action.get.GetResponse;
import org.elasticsearch.action.index.IndexRequest;
import org.elasticsearch.action.search.ClearScrollRequest;
import org.elasticsearch.action.search.SearchRequest;
import org.elasticsearch.action.search.SearchResponse;
import org.elasticsearch.action.search.SearchScrollRequest;
import org.elasticsearch.action.update.UpdateRequest;
import org.elasticsearch.client.RequestOptions;
import org.elasticsearch.client.RestHighLevelClient;
import org.elasticsearch.core.TimeValue;
import org.elasticsearch.index.query.BoolQueryBuilder;
import org.elasticsearch.index.query.QueryBuilders;
import org.elasticsearch.index.reindex.DeleteByQueryRequest;
import org.elasticsearch.search.Scroll;
import org.elasticsearch.search.SearchHit;
import org.elasticsearch.search.aggregations.AggregationBuilders;
import org.elasticsearch.search.aggregations.bucket.composite.CompositeAggregationBuilder;
import org.elasticsearch.search.aggregations.bucket.composite.ParsedComposite;
import org.elasticsearch.search.aggregations.bucket.composite.TermsValuesSourceBuilder;
import org.elasticsearch.search.aggregations.bucket.filter.Filters;
import org.elasticsearch.search.aggregations.bucket.filter.FiltersAggregationBuilder;
import org.elasticsearch.search.aggregations.bucket.filter.FiltersAggregator;
import org.elasticsearch.search.aggregations.bucket.filter.ParsedFilters;
import org.elasticsearch.search.aggregations.bucket.terms.ParsedStringTerms;
import org.elasticsearch.search.aggregations.bucket.terms.Terms;
import org.elasticsearch.search.aggregations.bucket.terms.TermsAggregationBuilder;
import org.elasticsearch.search.aggregations.metrics.Cardinality;
import org.elasticsearch.search.builder.SearchSourceBuilder;
import org.elasticsearch.search.sort.SortOrder;
import org.elasticsearch.xcontent.XContentType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.BeanUtils;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Service;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.in2it.cats.threat.console.constant.Constants;
import com.in2it.cats.threat.console.dto.AffectedDeviceResponseDTO;
import com.in2it.cats.threat.console.dto.CSVHeadersDTO;
import com.in2it.cats.threat.console.dto.CSVInvalidFieldDTO;
import com.in2it.cats.threat.console.dto.CSVStatusDataDTO;
import com.in2it.cats.threat.console.dto.CVERecordDTO;
import com.in2it.cats.threat.console.dto.CVERecordErrorDTO;
import com.in2it.cats.threat.console.dto.CVERecordJsonDTO;
import com.in2it.cats.threat.console.dto.CVERecordsHashCodedDataDTO;
import com.in2it.cats.threat.console.dto.CveDetailsDTO;
import com.in2it.cats.threat.console.dto.CveProductDTO;
import com.in2it.cats.threat.console.dto.CveVulnerabilityDTO;
import com.in2it.cats.threat.console.dto.CveVulnerabilityResponseDTO;
import com.in2it.cats.threat.console.dto.DashboardCVEDTO;
import com.in2it.cats.threat.console.dto.ProgressDTO;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.dto.SelectedDownloadRequestDTO;
import com.in2it.cats.threat.console.dto.ValidationSummaryDTO;
import com.in2it.cats.threat.console.dto.VersionModelDetailsDTO;
import com.in2it.cats.threat.console.enums.IndicesEnum;
import com.in2it.cats.threat.console.exception.CatsCustomException;
import com.in2it.cats.threat.console.exception.ElasticCustomException;
import com.in2it.cats.threat.console.service.DashboardCVEService;
import com.in2it.cats.threat.console.service.NvdCveService;
import com.in2it.cats.threat.console.util.ElasticIndexUtil;
import com.in2it.cats.threat.console.util.LocalDateAndTimeUtils;

import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;


@Service
@RequiredArgsConstructor
@Slf4j
public class DashboardCVEServiceImpl implements DashboardCVEService {
    private static final Logger logger = LoggerFactory.getLogger(DashboardCVEServiceImpl.class);

    private final RestHighLevelClient restHighLevelClient;
    private final ObjectMapper objectMapper;
    private final NvdCveService nvdCveService;

    List<String> expectedHeaders = List.of(Constants.VENDOR, Constants.MODEL, Constants.VERSION, Constants.IP, Constants.HOST);

    /**
     * Download CSV template
     * @param response
     */
    @Override
    public void downloadCsvTemplate(HttpServletResponse response) {
        String fileName = "Template.csv";
        response.setContentType(Constants.OCTET_STREAM);
        response.setCharacterEncoding(Constants.CSV_ENCODING);
        response.setHeader(Constants.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"");

        try (OutputStream out = response.getOutputStream()) {
            try (PrintWriter writer = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8))) {
                writer.println(Constants.CSV_HEADER_SUCCESS);
                writer.flush();
            }
        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error writing CSV template: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "download.csv.error"
            );
        }
    }


    @Override
    public ResponseDTO getStatus(String uuid) {
        GetRequest getRequest = new GetRequest(IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(), uuid);
        Map<String, Object> responseData = new HashMap<>();
        GetResponse getResponse = null;
        try {
            getResponse = restHighLevelClient.get(getRequest, RequestOptions.DEFAULT);
        } catch (IOException e) {
            logger.error("Failed to fetch CSV upload status from Elasticsearch. Index: {}, UUID: {}",IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(), uuid, e);
            throw new CatsCustomException(new IllegalArgumentException("Failed to get CSV Upload Status"),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(), "csv.status.failed");
        }
        if (!getResponse.isExists()) {
            return new ResponseDTO(false,"No CSV upload status found for uuid: " + uuid,null);
        }else {
            String sourceAsString = getResponse.getSourceAsString();
            CSVStatusDataDTO statusDTO = null;

            try {
                statusDTO = objectMapper.readValue(sourceAsString, CSVStatusDataDTO.class);
            } catch (Exception e) {
                logger.error("Failed to get CSV upload status document for UUID: {}",uuid, e);
                throw new CatsCustomException(new IllegalArgumentException("Failed to get CSV Upload Status"),
                        HttpStatus.NOT_FOUND.toString(), "csv.status.failed");
            }
            responseData.put(Constants.PERCENTAGE, statusDTO.getPercentage());
            responseData.put(Constants.STATUS, statusDTO.getStatus());
            responseData.put(Constants.STEP, statusDTO.getStep());

            return new ResponseDTO(true, responseData, null);
        }
    }

    @Override
    public void processRecordsWithCsv(byte[] fileBytes, String uuid) {
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,10,Constants.CSV_STATUS_IN_PROGRESS,Constants.PROCESS_STARTS,0,0,0,0);
        createDocumentForCsvStatus(csvStatusDataDTO);
        CompletableFuture
                .supplyAsync(() -> csvToDtoValidateAndParse(uuid, fileBytes))
                .thenAcceptAsync(cveRecords -> validateAndUploadData(cveRecords, uuid))
                .exceptionally(ex -> {
                    logger.error("CSV async processing failed", ex);
                    return null;
                });
    }

    @Override
    public void processRecordsWithJson(CVERecordJsonDTO recordJsonDto, String uuid) {
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,10,Constants.CSV_STATUS_IN_PROGRESS,Constants.PROCESS_STARTS,0,0,0,0);
        createDocumentForCsvStatus(csvStatusDataDTO);
        CompletableFuture
                .supplyAsync(() -> jsonToDtoValidateAndParse(uuid, recordJsonDto))
                .thenAcceptAsync(cveRecords -> validateAndUploadData(cveRecords, uuid))
                .exceptionally(ex -> {
                    logger.error("JSON Form async processing failed", ex);
                    return null;
                });
    }

    private void createDocumentForCsvStatus(CSVStatusDataDTO csvStatusDataDTO) {
        try {
            String jsonString = objectMapper.writeValueAsString(csvStatusDataDTO);
            IndexRequest request = new IndexRequest(IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue()).id(csvStatusDataDTO.getUuid()).source(jsonString,XContentType.JSON);
            restHighLevelClient.index(request, RequestOptions.DEFAULT);
        } catch (Exception e) {
            logger.error("Elasticsearch processing fail while creating document. Index: {}, ID: {}", IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(), csvStatusDataDTO.getUuid(), e);
        }
    }

    private void updateDocumentForCsvStatus(CSVStatusDataDTO csvStatusDataDTO) {
        try {
            String jsonString = objectMapper.writeValueAsString(csvStatusDataDTO);
            UpdateRequest request = new UpdateRequest(IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(), csvStatusDataDTO.getUuid()).doc(jsonString, XContentType.JSON).docAsUpsert(false);
            restHighLevelClient.update(request, RequestOptions.DEFAULT);
        } catch (Exception e) {
            logger.error("Elasticsearch processing fail while updating document due to Document not found for update. Index: {}, ID: {}", IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(), csvStatusDataDTO.getUuid(), e);
        }
    }

    private void validateAndUploadData(List<CVERecordDTO> cveRecords, String uuid) {

        List<CVERecordsHashCodedDataDTO> validRecords = new ArrayList<>();
        List<CVERecordErrorDTO> invalidRecords = new ArrayList<>();
        List<CVERecordErrorDTO> duplicateRecords = new ArrayList<>();
        Set<String> seenHashes = new HashSet<>();

        List<CVERecordsHashCodedDataDTO> allCVERecordsHashCodedData = new ArrayList<>();

        for (CVERecordDTO cveRecord : cveRecords) {
            String pipeSeparatedCVERecord = String.join("|", cveRecord.getVendor(), cveRecord.getModel(), cveRecord.getVersion(), cveRecord.getIp(), cveRecord.getHost());
            String hashCodeValue = getSHA256Hash(pipeSeparatedCVERecord);
            CVERecordsHashCodedDataDTO cveRecordsHashCodedDataDTO = new CVERecordsHashCodedDataDTO(cveRecord,uuid,hashCodeValue);
            allCVERecordsHashCodedData.add(cveRecordsHashCodedDataDTO);

            CSVInvalidFieldDTO validateFieldsData = validateRecord(cveRecord);

            if (!seenHashes.add(hashCodeValue)) {
                CSVInvalidFieldDTO duplicateError =new CSVInvalidFieldDTO("Duplicate","Duplicate Entry Detected in Uploaded File/Entries");
                duplicateRecords.add(new CVERecordErrorDTO(cveRecordsHashCodedDataDTO, duplicateError));
            }else {
                if (Constants.ERROR.equals(validateFieldsData.getErrorStatus())) {
                    CVERecordsHashCodedDataDTO cveRecordsHashCodedData=new CVERecordsHashCodedDataDTO(cveRecord,uuid,hashCodeValue);
                    CSVInvalidFieldDTO csvInvalidFieldDTO = new CSVInvalidFieldDTO(validateFieldsData.getErrorStatus(),validateFieldsData.getErrorMessage());
                    CVERecordErrorDTO cveRecordErrorDTO = new CVERecordErrorDTO(cveRecordsHashCodedData,csvInvalidFieldDTO);

                    cveRecordErrorDTO.setCsvInvalidFieldDTO(csvInvalidFieldDTO);

                    invalidRecords.add(cveRecordErrorDTO);
                } else {
                    validRecords.add(new CVERecordsHashCodedDataDTO(cveRecord,uuid,hashCodeValue));
                }
            }
        }
        CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,70,Constants.CSV_STATUS_IN_PROGRESS,Constants.STEP_DUPLICATE_IN_FILE,0,0,0,0);
        updateDocumentForCsvStatus(csvStatusDataDTO);

        Set<String> currentDataHashCodeValue = validRecords.stream()
                .map(CVERecordsHashCodedDataDTO::getHashCodeValue)
                .collect(Collectors.toSet());

        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.query(QueryBuilders.termsQuery(Constants.SHA_KEY, currentDataHashCodeValue));
        sourceBuilder.fetchSource(new String[]{Constants.SHA_KEY}, null);
        sourceBuilder.size(currentDataHashCodeValue.size());

        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());
        searchRequest.source(sourceBuilder);

        SearchResponse response = null;
        try {
            response = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
        } catch (IOException e) {
            logger.error("Failed to search Elasticsearch for duplicate hashCodeValue entries. Index: {}",IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue(), e);
        }

        Set<String> existingHashes = new HashSet<>();
        if (response != null && response.getHits() != null) {
            for (SearchHit hit : response.getHits().getHits()) {
                Object value = hit.getSourceAsMap().get(Constants.SHA_KEY);
                if (value != null) {
                    existingHashes.add(value.toString());
                }
            }
        }

        for (CVERecordsHashCodedDataDTO record : validRecords) {
            if (existingHashes.contains(record.getHashCodeValue())) {
                CSVInvalidFieldDTO duplicateError = new CSVInvalidFieldDTO("Duplicate","Duplicate Entry Detected in Database.");
                duplicateRecords.add(new CVERecordErrorDTO(record, duplicateError));
            }
        }

        validRecords.removeIf(record -> existingHashes.contains(record.getHashCodeValue()));
        csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,90,Constants.CSV_STATUS_IN_PROGRESS,Constants.STEP_DUPLICATE_IN_DATABASE,0,0,0,0);
        updateDocumentForCsvStatus(csvStatusDataDTO);

        int successCount=validRecords.size();
        int invalidCount=invalidRecords.size();
        int duplicateCount=duplicateRecords.size();

        createDocumentForSuccess(validRecords);
        List<CVERecordErrorDTO> allErrorRecords = new ArrayList<>();
        allErrorRecords.addAll(invalidRecords);
        allErrorRecords.addAll(duplicateRecords);
        createDocumentForError(allErrorRecords);

        csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,100,Constants.COMPLETED,Constants.COMPLETED,successCount,duplicateCount,invalidCount,duplicateCount);
        updateDocumentForCsvStatus(csvStatusDataDTO);

    }

    private String getSHA256Hash(String input) {
        MessageDigest md = null;
        try {
            md = MessageDigest.getInstance("SHA-256");
        } catch (Exception e) {
            logger.error("Unexpected error while generating SHA-256 hash for input: {}", input, e);
        }
        byte[] digest = md.digest(input.getBytes());
        StringBuilder sb = new StringBuilder();
        for (byte b : digest) sb.append(String.format("%02x", b));
        return sb.toString();
    }

    private CSVInvalidFieldDTO validateRecord(CVERecordDTO cveRecord) {

        if (isInvalid(cveRecord.getVendor())) {
            return new CSVInvalidFieldDTO(Constants.ERROR, Constants.VENDOR_MISSING);
        }else if (isInvalid(cveRecord.getModel())) {
            return new CSVInvalidFieldDTO(Constants.ERROR, Constants.MODEL_MISSING);
        }
        return new CSVInvalidFieldDTO(Constants.VALID, null);
    }


    private boolean isInvalid(String value) {
        return value == null || value.trim().isEmpty() || "N/A".equalsIgnoreCase(value.trim());
    }

    private void createDocumentForSuccess(List<CVERecordsHashCodedDataDTO> validRecords) {
        BulkRequest bulkRequest = new BulkRequest();
        try {
            for (CVERecordsHashCodedDataDTO record : validRecords) {

                CVERecordDTO dto = record.getCveRecordDTO();

                Map<String, Object> document = new HashMap<>();
                document.put(Constants.VENDOR, dto.getVendor());
                document.put(Constants.MODEL, dto.getModel());
                document.put(Constants.VERSION, dto.getVersion());
                document.put(Constants.IP, dto.getIp());
                document.put(Constants.HOST, dto.getHost());
                document.put(Constants.TIME_STAMP, createUTCTimeZone());
                document.put(Constants.UUID, record.getUuid());
                document.put(Constants.SHA_KEY, record.getHashCodeValue());

                IndexRequest indexRequest = new IndexRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue()).id(UUID.randomUUID().toString()).source(document);

                bulkRequest.add(indexRequest);
            }

            if (bulkRequest.numberOfActions() > 0) {
                BulkResponse response = restHighLevelClient.bulk(bulkRequest, RequestOptions.DEFAULT);

                if (response.hasFailures()) {
                    logger.error("Bulk upload completed with failures: {}", response.buildFailureMessage());
                } else {
                    logger.info("Successfully uploaded {} records into index {}", validRecords.size(), IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue());
                }
            }

        } catch (Exception e) {
            logger.error("Elasticsearch bulk upload failed for index: {}", IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue(), e);
        }
    }

    private void createDocumentForError(List<CVERecordErrorDTO> invalidRecords) {
        BulkRequest bulkRequest = new BulkRequest();
        try {
            for (CVERecordErrorDTO record : invalidRecords) {

                CVERecordsHashCodedDataDTO cveRecordsHashCodedDataDTO = record.getCveRecordsHashCodedDataDTO();

                Map<String, Object> document = new HashMap<>();
                document.put(Constants.VENDOR, cveRecordsHashCodedDataDTO.getCveRecordDTO().getVendor());
                document.put(Constants.MODEL, cveRecordsHashCodedDataDTO.getCveRecordDTO().getModel());
                document.put(Constants.VERSION, cveRecordsHashCodedDataDTO.getCveRecordDTO().getVersion());
                document.put(Constants.IP, cveRecordsHashCodedDataDTO.getCveRecordDTO().getIp());
                document.put(Constants.HOST, cveRecordsHashCodedDataDTO.getCveRecordDTO().getHost());
                document.put(Constants.TIME_STAMP, createUTCTimeZone());
                document.put(Constants.UUID, cveRecordsHashCodedDataDTO.getUuid());
                document.put(Constants.SHA_KEY, record.getCveRecordsHashCodedDataDTO().getHashCodeValue());
                document.put(Constants.STATUS, record.getCsvInvalidFieldDTO().getErrorStatus());
                document.put(Constants.ERROR_MESSAGE, record.getCsvInvalidFieldDTO().getErrorMessage());

                IndexRequest indexRequest = new IndexRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue()).id(UUID.randomUUID().toString()).source(document);

                bulkRequest.add(indexRequest);
            }

            if (bulkRequest.numberOfActions() > 0) {
                BulkResponse response = restHighLevelClient.bulk(bulkRequest, RequestOptions.DEFAULT);

                if (response.hasFailures()) {
                    logger.error("Bulk upload completed with failures: {}", response.buildFailureMessage());
                } else {
                    logger.info("Successfully uploaded {} records into index {}", invalidRecords.size(), IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue());
                }
            }

        } catch (Exception e) {
            logger.error("Elasticsearch bulk upload failed for index: {}", IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue(), e);
        }
    }

    private List<CVERecordDTO> csvToDtoValidateAndParse(String uuid, byte[] csvBytes) {
        CSVHeadersDTO headerValidation = validateHeaders(csvBytes);
        if (!headerValidation.getIsValid()) {
            CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,30,Constants.FAILED,Constants.INVALID_HEADERS,0,0,0,0);
            updateDocumentForCsvStatus(csvStatusDataDTO);
            throw new CatsCustomException(new IllegalArgumentException(headerValidation.getMessage()),HttpStatus.BAD_REQUEST.toString(),"csv.header.invalid");
        }else {
            List<CVERecordDTO> records = new ArrayList<>();
            List<CVERecordDTO> invalidRecords = new ArrayList<>();
            try (BufferedReader reader = new BufferedReader(
                    new InputStreamReader(
                            new ByteArrayInputStream(csvBytes),
                            StandardCharsets.UTF_8))) {

                String line;
                boolean isHeader = true;

                while ((line = reader.readLine()) != null) {
                    if (line.trim().isEmpty()) {
                        continue;
                    }
                    if (isHeader) {
                        isHeader = false;
                        continue;
                    }
                    String[] fields = line.split(",", -1);
                    boolean hasExtraData = fields.length > expectedHeaders.size() &&
                            Arrays.stream(fields, expectedHeaders.size(), fields.length)
                                    .anyMatch(f -> f != null && !f.trim().isEmpty());

                    if (hasExtraData) {
                        logger.warn("Invalid CSV row (column mismatch). Expected: {}, Found: {}, Row: {}",
                                expectedHeaders, fields.length, line);
                        CVERecordDTO invalidDto = new CVERecordDTO();
                        invalidDto.setVendor(fields.length > 0 ? fields[0].trim() : null);
                        invalidDto.setModel(fields.length > 1 ? fields[1].trim() : null);
                        invalidDto.setVersion(fields.length > 2 ? fields[2].trim() : null);
                        invalidDto.setIp(fields.length > 3 ? fields[3].trim() : null);
                        invalidDto.setHost(fields.length > 4 ? fields[4].trim() : null);
                        invalidRecords.add(invalidDto);
                        continue;
                    }else {
                        CVERecordDTO dto = new CVERecordDTO();
                        dto.setVendor(fields[0].trim());
                        dto.setModel(fields[1].trim());
                        dto.setVersion(fields[2].trim());
                        dto.setIp(fields[3].trim());
                        dto.setHost(fields[4].trim());
                        records.add(dto);
                    }
                }

                if (!invalidRecords.isEmpty()) {
                    createDocumentForErrorInCsvFile(uuid, invalidRecords);
                }
            } catch (Exception e) {
                logger.error("CSV parsing failed", e);
            }
            CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,30,Constants.CSV_STATUS_IN_PROGRESS,Constants.HEADERS_VERIFIED,0,0,0,0);
            updateDocumentForCsvStatus(csvStatusDataDTO);
            return records;
        }
    }

    private CSVHeadersDTO validateHeaders(byte[] fileBytes) {
        CSVHeadersDTO csvValidHeadersDTO = new CSVHeadersDTO();
        try (BufferedReader reader = new BufferedReader(new InputStreamReader(new ByteArrayInputStream(fileBytes), StandardCharsets.UTF_8))) {

            String headerLine = reader.readLine();
            if (headerLine == null || headerLine.trim().isEmpty()) {
                csvValidHeadersDTO.setIsValid(false);
                csvValidHeadersDTO.setMessage("CSV header is missing or empty.");
                return csvValidHeadersDTO;
            }else {
                List<String> actualHeaders = Arrays.stream(headerLine.split(","))
                        .map(h -> h.trim().toLowerCase())
                        .collect(Collectors.toList());

                if (!actualHeaders.equals(expectedHeaders)) {
                    csvValidHeadersDTO.setIsValid(false);
                    csvValidHeadersDTO.setMessage("Invalid headers in CSV File.");
                    return csvValidHeadersDTO;
                }
                csvValidHeadersDTO.setIsValid(true);
                csvValidHeadersDTO.setMessage("Headers Validated");
                return csvValidHeadersDTO;
            }
        } catch (Exception e) {
            csvValidHeadersDTO.setIsValid(false);
            csvValidHeadersDTO.setMessage("Error while reading CSV header.");
            return csvValidHeadersDTO;
        }
    }

    private void createDocumentForErrorInCsvFile(String uuid, List<CVERecordDTO> invalidRecordsInCsv) {
        BulkRequest bulkRequest = new BulkRequest();
        try {
            for (CVERecordDTO record : invalidRecordsInCsv) {

                Map<String, Object> document = new HashMap<>();
                document.put(Constants.VENDOR, record.getVendor());
                document.put(Constants.MODEL, record.getModel());
                document.put(Constants.VERSION, record.getVersion());
                document.put(Constants.IP, record.getIp());
                document.put(Constants.HOST, record.getHost());
                document.put(Constants.TIME_STAMP, createUTCTimeZone());
                document.put(Constants.UUID, uuid);
                document.put(Constants.STATUS, Constants.FAILED);
                document.put(Constants.ERROR_MESSAGE, Constants.ERROR_ROWS);

                IndexRequest indexRequest = new IndexRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue()).id(UUID.randomUUID().toString()).source(document);

                bulkRequest.add(indexRequest);
            }

            if (bulkRequest.numberOfActions() > 0) {
                BulkResponse response = restHighLevelClient.bulk(bulkRequest, RequestOptions.DEFAULT);

                if (response.hasFailures()) {
                    logger.error("Bulk upload completed with failures: {}", response.buildFailureMessage());
                } else {
                    logger.info("Successfully uploaded {} records into index {}", invalidRecordsInCsv.size(), IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue());
                }
            }

        } catch (Exception e) {
            logger.error("Elasticsearch bulk upload failed for index: {}", IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue(), e);
        }
    }

    private String createUTCTimeZone() {
        long millis = System.currentTimeMillis();
        Instant instant = Instant.ofEpochMilli(millis);
        String isoTime = instant.toString();
        return isoTime;
    }

    private List<CVERecordDTO> jsonToDtoValidateAndParse(String uuid, CVERecordJsonDTO cveRecordJsonDto){

        CSVHeadersDTO requiredFieldsValidation = validateRequiredFields(cveRecordJsonDto);
        if (!requiredFieldsValidation.getIsValid()) {
            throw new CatsCustomException(new IllegalArgumentException(requiredFieldsValidation.getMessage()),HttpStatus.BAD_REQUEST.toString(),"required.fields.invalid");
        }else {
            List<CVERecordDTO> records = new ArrayList<>();
            for (CVERecordJsonDTO.IPHostname ipHost : cveRecordJsonDto.getIpHostName()) {
                records.add(new CVERecordDTO(
                        cveRecordJsonDto.getVendor(),
                        cveRecordJsonDto.getModel(),
                        cveRecordJsonDto.getVersion(),
                        ipHost.getIp(),
                        ipHost.getHostName()
                ));
            }
            CSVStatusDataDTO csvStatusDataDTO = CSVStatusDataDTO.forStatusAndProgress(uuid,30,Constants.CSV_STATUS_IN_PROGRESS,Constants.HEADERS_VERIFIED,0,0,0,0);
            updateDocumentForCsvStatus(csvStatusDataDTO);
            return records;
        }
    }

    private CSVHeadersDTO validateRequiredFields(CVERecordJsonDTO record) {
        CSVHeadersDTO csvValidHeadersDTO = new CSVHeadersDTO();
        if (isMissing(record.getVendor()) || isMissing(record.getModel())) {
            csvValidHeadersDTO.setIsValid(false);
            csvValidHeadersDTO.setMessage("Required fields are missing or empty.");
            return csvValidHeadersDTO;
        }else {
            csvValidHeadersDTO.setIsValid(true);
            csvValidHeadersDTO.setMessage("Required Fields are Validated");
            return csvValidHeadersDTO;
        }
    }

    private boolean isMissing(String value) {
        return value == null || value.trim().isEmpty() || "N/A".equalsIgnoreCase(value.trim());
    }

    @Override
    public void proceedDataWithValidRowsAsync(String uuid) {
        if (uuid == null || uuid.isEmpty()) {
            throw new CatsCustomException(new IllegalArgumentException("UUID cannot be null or empty"),HttpStatus.BAD_REQUEST.toString(),"uuid.required");
        }
        CompletableFuture
                .runAsync(() -> {
                    proceedDataWithValidRows(uuid);
                })
                .exceptionally(ex -> {
                    logger.error("Async data processing failed for UUID {}", uuid, ex);
                    return null;
                });
    }



    public void proceedDataWithValidRows(String uuid) {
        nvdCveService.fetchAllCves(uuid);
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.query(QueryBuilders.termQuery("uuid", uuid));
        sourceBuilder.size(1000);
        sourceBuilder.sort("_id", SortOrder.ASC);
        searchRequest.source(sourceBuilder);

        Object[] searchAfterValues = null;
        try {
            while (true) {
                if (searchAfterValues != null) {
                    sourceBuilder.searchAfter(searchAfterValues);
                }
                SearchResponse searchResponse = null;
                try {
                    searchResponse = restHighLevelClient.search(searchRequest,RequestOptions.DEFAULT);
                } catch (IOException e) {
                    logger.error("Failed to fetch data for UUID {}", uuid, e);
                }
                SearchHit[] hits = searchResponse.getHits().getHits();
                if (hits.length == 0) {
                    logger.warn("No records found for UUID {} in {}", uuid, IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue());
                    break;
                }else {
                    BulkRequest bulkRequest = new BulkRequest();
                    for (SearchHit hit : hits) {
                        Map<String, Object> source = hit.getSourceAsMap();
                        source.remove("uuid");
                        IndexRequest indexRequest = new IndexRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue()).id(hit.getId()).source(source);
                        bulkRequest.add(indexRequest);
                    }

                    try {
                        restHighLevelClient.bulk(bulkRequest, RequestOptions.DEFAULT);
                        searchAfterValues = hits[hits.length - 1].getSortValues();
                    } catch (IOException e) {
                        logger.error("Bulk indexing failed for UUID {}", uuid, e);
                    }
                }
            }
            deleteByUuid(IndicesEnum.VENDOR_DEVICE_MAPPING_SUCCESS.getValue(), uuid);
            deleteByUuid(IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue(), uuid);
        } catch (Exception e) {
            logger.error("Failed to process records for UUID {}", uuid, e);
        }
    }

    private void deleteByUuid(String indexName, String uuid) {

        DeleteByQueryRequest deleteRequest = new DeleteByQueryRequest(indexName);
        deleteRequest.setQuery(QueryBuilders.termQuery("uuid", uuid));
        deleteRequest.setConflicts("proceed");
        deleteRequest.setRefresh(true);

        try {
            restHighLevelClient.deleteByQuery(deleteRequest,RequestOptions.DEFAULT);
        } catch (IOException e) {
            logger.error("Failed to delete UUID {} from {}",uuid,indexName,e);
        }
    }

    /**
     * Download all data as CSV
     * @param response
     * @param uniqueId
     */
    @Override
    public void downloadAllDataAsCsv(HttpServletResponse response, String uniqueId) {
        validateCsvUploadCompleted(uniqueId);
        String fileName = "error-cve-data-" + LocalDate.now() + ".csv";

        response.setContentType(Constants.OCTET_STREAM);
        response.setCharacterEncoding(Constants.CSV_ENCODING);
        response.setHeader(Constants.CONTENT_DISPOSITION, "attachment; filename=\"" + fileName + "\"");

        try (OutputStream out = response.getOutputStream();
             PrintWriter writer = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8))) {
            out.write(0xEF);
            out.write(0xBB);
            out.write(0xBF);

            writer.println(Constants.CSV_HEADER_ERROR);
            streamDataFromElasticsearch(writer,uniqueId);
            writer.flush();
        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error generating CSV: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "download.all.csv.error"
            );
        }
    }

    /**
     * Helper method to stream data from Elasticsearch
     * @param writer
     * @param uniqueId
     */
    private void streamDataFromElasticsearch(PrintWriter writer, String uniqueId) {
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.size(1000);
        BoolQueryBuilder boolQuery = QueryBuilders.boolQuery()
                .must(QueryBuilders.matchPhraseQuery(Constants.UUID, uniqueId));
        sourceBuilder.query(boolQuery);
        sourceBuilder.sort(Constants.TIME_STAMP, SortOrder.DESC);
        searchRequest.source(sourceBuilder);
        searchRequest.scroll(TimeValue.timeValueMinutes(1));

        try {
            SearchResponse scrollResp = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
            String scrollId = scrollResp.getScrollId();
            SearchHit[] hits = scrollResp.getHits().getHits();

            while (hits != null && hits.length > 0) {
                for (SearchHit hit : hits) {
                    Map<String, Object> sourceAsMap = hit.getSourceAsMap();

                    DashboardCVEDTO dto =fromMap(sourceAsMap);
                    writer.println(
                            escapeCsv(dto.getVendor()) + "," +
                                    escapeCsv(dto.getModel()) + "," +
                                    escapeCsv(dto.getVersion()) + "," +
                                    escapeCsv(dto.getIp()) + "," +
                                    escapeCsv(dto.getHost()) + "," +
                                    escapeCsv(dto.getStatus()) + "," +
                                    escapeCsv(dto.getErrorMessage())
                    );
                }

                SearchScrollRequest scrollRequest = new SearchScrollRequest(scrollId);
                scrollRequest.scroll(TimeValue.timeValueMinutes(1));
                scrollResp = restHighLevelClient.scroll(scrollRequest, RequestOptions.DEFAULT);
                scrollId = scrollResp.getScrollId();
                hits = scrollResp.getHits().getHits();
            }

            if (scrollId != null) {
                ClearScrollRequest clearScrollRequest = new ClearScrollRequest();
                clearScrollRequest.addScrollId(scrollId);
                restHighLevelClient.clearScroll(clearScrollRequest, RequestOptions.DEFAULT);
            }

        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error streaming from Elasticsearch : {}"+e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "elasticsearch.internal.error"
            );
        }
    }

    private String escapeCsv(String field) {
        if (field.contains(",") || field.contains("\"") || field.contains("\n") || field.contains("\r")) {

            String escaped = field.replace("\"", "\"\"");
            return "\"" + escaped + "\"";
        }
        return field;
    }

    /**
     * Get paginated error details
     * @param uniqueId
     * @param searchAfterValues
     * @return
     */
    @Override
    public ResponseDTO getPaginatedErrorDetails(String uniqueId,  String searchAfterValues) {
        validateCsvUploadCompleted(uniqueId);

        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_MAPPING_ERROR.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();

        BoolQueryBuilder boolQuery = QueryBuilders.boolQuery()
                .must(QueryBuilders.matchPhraseQuery(Constants.UUID, uniqueId));

        sourceBuilder.size(20);
        sourceBuilder.query(boolQuery);

        sourceBuilder.sort(Constants.TIME_STAMP, SortOrder.ASC);

        if (searchAfterValues != null && !searchAfterValues.isEmpty()) {
            try {
                sourceBuilder.searchAfter(new Object[]{searchAfterValues});
            } catch (NumberFormatException e) {
                logger.warn("Invalid searchAfterKey: {}",searchAfterValues);
            }
        }
        searchRequest.source(sourceBuilder);


        HashMap<String, Object> results = new HashMap<>();
        try {

            List<DashboardCVEDTO> result = new ArrayList<>();
            SearchResponse response = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
            SearchHit[] hits = response.getHits().getHits();

            for (SearchHit hit : hits) {
                Map<String, Object> source = hit.getSourceAsMap();

                DashboardCVEDTO row =fromMap(source);
                result.add(row);
            }

            long totalHits=0;
            if(response.getHits()!=null){
                TotalHits hit= response.getHits().getTotalHits();
                if(hit!=null)
                    totalHits=hit.value;
            }

            results.put(Constants.ROWS, result);
            results.put(Constants.TOTAL_COUNT, totalHits);
            if (hits.length > 0) {
                Object[] sortValues = hits[hits.length - 1].getSortValues();
                results.put(Constants.SEARCH_AFTER_KEY, sortValues[0].toString());
            }else {
                results.put(Constants.SEARCH_AFTER_KEY, null);
            }

            return new ResponseDTO(true, results, null);
        } catch (IOException e) {

            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching paginated data from Elasticsearch: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "elasticsearch.pagination.error"
            );
        }
    }

    /**
     * Helper method to convert Elasticsearch document to DashboardCVEDTO
     * @param sourceRowData
     * @return DashboardCVEDTO
     */
    public  DashboardCVEDTO fromMap(Map<String, Object> sourceRowData) {
        Map<String, Object> source = new CaseInsensitiveMap<>();
        source.putAll(sourceRowData);
        return new DashboardCVEDTO(
                String.valueOf(source.getOrDefault(Constants.VENDOR, "")),
                String.valueOf(source.getOrDefault(Constants.MODEL, "")),
                String.valueOf(source.getOrDefault(Constants.VERSION, "")),
                String.valueOf(source.getOrDefault(Constants.IP, "")),
                String.valueOf(source.getOrDefault(Constants.HOST, "")),
                String.valueOf(source.getOrDefault(Constants.STATUS, "")),
                String.valueOf(source.getOrDefault(Constants.ERROR_MESSAGE, ""))

        );
    }

    /**
     * Get current CSV progress
     * @param uniqueId
     * @return ResponseDTO
     */
    @Override
    public ResponseDTO currentCsvProgress(String uniqueId) {
        Optional<Map<String, Object>> latestOpt = getLatestCsvProgress(uniqueId);

        ProgressDTO progress = new ProgressDTO();
        if (latestOpt.isPresent()) {
            Map<String, Object> source = latestOpt.get();
            String percentage = String.valueOf(source.getOrDefault(Constants.PERCENTAGE, "0"));
            String status = String.valueOf(source.getOrDefault(Constants.STATUS, "Unknown"));

            progress.setPercentage(Double.parseDouble(percentage));
            progress.setStatus(status);
        } else {

            progress.setPercentage(0);
            progress.setStatus("Unknown");
        }

        return new ResponseDTO(true, progress, null);
    }

    /**
     * Get validation summary count
     * @param uniqueId
     * @return ResponseDTO
     */
    @Override
    public ResponseDTO getValidationSummary(String uniqueId) {
        validateCsvUploadCompleted(uniqueId);
        Optional<Map<String, Object>> latestOpt = getLatestCsvProgress(uniqueId);
        ValidationSummaryDTO progress = new ValidationSummaryDTO();
        if (latestOpt.isPresent()) {
            Map<String, Object> source = latestOpt.get();
            progress.setRowsValidated((int) source.getOrDefault(Constants.ROWS_VALIDATED, 0));
            progress.setRowsWithError((int)source.getOrDefault(Constants.ROWS_WITH_ERROR, 0));
            progress.setInvalidRows((int)source.getOrDefault(Constants.INVALID_ROWS, 0));
            progress.setMissingValues((int)source.getOrDefault(Constants.MISSING_VALUES, 0));
            progress.setIncorrectFormats((int)source.getOrDefault(Constants.INCORRECT_FORMATS, 0));
            progress.setDuplicateEntries((int)source.getOrDefault(Constants.DUPLICATE_ENTRIES, 0));

        }
        return new ResponseDTO(true, progress, null);
    }

    /**
     * Helper method to get latest CSV progress
     * @param uniqueId
     * @return Optional<Map<String, Object>>
     */
    private Optional<Map<String, Object>> getLatestCsvProgress(String uniqueId) {
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_UPLOAD_CSV_STATUS.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();

        BoolQueryBuilder boolQuery = QueryBuilders.boolQuery()
                .must(QueryBuilders.termQuery(Constants.UUID, uniqueId));

        sourceBuilder.query(boolQuery);
        sourceBuilder.sort(Constants.TIME_STAMP, SortOrder.DESC);
        sourceBuilder.size(1);

        searchRequest.source(sourceBuilder);

        try {
            SearchResponse response = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
            SearchHit[] hits = response.getHits().getHits();

            if (hits.length > 0) {
                return Optional.of(hits[0].getSourceAsMap());
            }
            return Optional.empty();

        } catch (IOException e) {
            logger.error("Error fetching latest CSV progress for uuid: {}", uniqueId, e);
            return Optional.empty();
        }
    }

    /**
     * Helper method to check if CSV upload is completed successfully
     * @param uniqueId
     * @return boolean
     */
    private boolean isCsvUploadCompletedSuccessfully(String uniqueId) {
        Optional<Map<String, Object>> latestOpt = getLatestCsvProgress(uniqueId);

        if (latestOpt.isEmpty()) {
            return false;
        }

        Map<String, Object> source = latestOpt.get();

        String status = String.valueOf(source.getOrDefault(Constants.STATUS, "")).trim();
        String percentageStr = String.valueOf(source.getOrDefault(Constants.PERCENTAGE, "0")).trim();

        int percentage;
        try {
            percentage = Integer.parseInt(percentageStr);
        } catch (NumberFormatException e) {
            logger.warn("Invalid percentage value for uuid {}: {}", uniqueId, percentageStr);
            return false;
        }

        return "Completed".equalsIgnoreCase(status) && percentage == 100;
    }

    @Override
    public ResponseDTO getVendorDeviceDetails(String vendorName,int page, int size) {

        Map<String, Object> response = new HashMap<>();
        List<Map<String, Object>> vendorDetails = new ArrayList<>();
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.from(page * size);
        sourceBuilder.size(size);
        if (vendorName != null && !vendorName.trim().isEmpty()) {
            sourceBuilder.query(
                    QueryBuilders.wildcardQuery(Constants.VENDOR, "*"+vendorName+"*").caseInsensitive(true)
            );
        } else {
            sourceBuilder.query(QueryBuilders.matchAllQuery());
        }

        searchRequest.source(sourceBuilder);

        try {
            SearchResponse searchResponse = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
            SearchHit[] hits = searchResponse.getHits().getHits();
            response.put(Constants.TOTAL_COUNT,searchResponse.getHits().getTotalHits().value);

            for (SearchHit hit :hits) {
                vendorDetails.add(hit.getSourceAsMap());
            }

        } catch (Exception e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching paginated data from Elasticsearch: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.fetch.data"
            );
        }

        response.put(Constants.ROWS,vendorDetails);

        return new ResponseDTO(true, response,null);
    }



    @Override
    public ResponseDTO getCveVulnerabilities(String cveId, int page, int size) {

        Map<String, Object> response = new HashMap<>();
        List<CveVulnerabilityResponseDTO> cveVulnerabilities = new ArrayList<>();
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.from(page * size);
        sourceBuilder.size(size);
        if (cveId != null && !cveId.trim().isEmpty()) {
            sourceBuilder.query(
                    QueryBuilders.wildcardQuery(Constants.CVE_ID, "*"+cveId+"*").caseInsensitive(true)
            );
        } else {
            sourceBuilder.query(QueryBuilders.matchAllQuery());
        }

        searchRequest.source(sourceBuilder);
        Map<String, Set<CveProductDTO>> cveMap = new HashMap<>();
        try {
            SearchResponse searchResponse = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
            SearchHit[] hits = searchResponse.getHits().getHits();
            response.put(Constants.TOTAL_COUNT,searchResponse.getHits().getTotalHits().value);

            for (SearchHit hit :hits) {


                CveVulnerabilityResponseDTO cveVulnerabilityResponseDTO = new CveVulnerabilityResponseDTO();
                Map<String, Object> sourceAsMap = hit.getSourceAsMap();
                CveVulnerabilityDTO cveVulnerabilityDTO = objectMapper.convertValue(sourceAsMap, CveVulnerabilityDTO.class);
                cveVulnerabilityResponseDTO.setCveId(cveVulnerabilityDTO.getCveId());
                cveVulnerabilityResponseDTO.setBaseScore(cveVulnerabilityDTO.getBaseScore());
                cveVulnerabilityResponseDTO.setSeverity(cveVulnerabilityDTO.getBaseSeverity());
                cveVulnerabilities.add(cveVulnerabilityResponseDTO);
                cveMap.put(cveVulnerabilityDTO.getCveId(),cveVulnerabilityDTO.getVendorModel());

            }

        } catch (Exception e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching data from Elasticsearch: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.fetch.data"
            );
        }
        if(!cveMap.isEmpty()) {
            Map<String, Map<String, Object>> affectedDeviceCounts = getAffectedDeviceCounts(cveMap);


            cveVulnerabilities.forEach(cveVulnerability ->{
                Map<String, Object> data = affectedDeviceCounts.get(cveVulnerability.getCveId());
                cveVulnerability.setHost(((Number) data.getOrDefault(Constants.TOTAL_COUNT,0)).longValue());
                cveVulnerability.setVendors((Set<String>)data.getOrDefault(Constants.VENDORS, Collections.emptySet()));
                cveVulnerability.setModels((Set<String>) data.getOrDefault(Constants.MODELS, Collections.emptySet()));

            });
        }
        response.put(Constants.ROWS,cveVulnerabilities);

        return new ResponseDTO(true, response,null);

    }


    private Map<String, Map<String, Object>> getAffectedDeviceCounts(Map<String, Set<CveProductDTO>> cveMap) {
        List<FiltersAggregator.KeyedFilter> keyedFilters = new ArrayList<>();

        for (Map.Entry<String, Set<CveProductDTO>> entry : cveMap.entrySet()) {
            String cveId = entry.getKey();
            Set<CveProductDTO> products = entry.getValue();

            BoolQueryBuilder cveBoolQuery = QueryBuilders.boolQuery();

            Map<String, List<String>> vmToVersions = products.stream()
                    .collect(Collectors.groupingBy(
                            p -> p.getVendor() + "|" + p.getModel(),
                            Collectors.mapping(
                                    p -> p.getVersion() == null || p.getVersion().isBlank() ? "*" : p.getVersion(),
                                    Collectors.toList()
                            )));

            for (Map.Entry<String, List<String>> vmEntry : vmToVersions.entrySet()) {
                String vmKey = vmEntry.getKey();
                String[] parts = vmKey.split("\\|", 2);
                String vendor = parts[0];
                String model = parts[1];
                List<String> versions = vmEntry.getValue();

                BoolQueryBuilder pairClause = QueryBuilders.boolQuery()
                        .filter(QueryBuilders.termQuery(Constants.VENDOR, vendor).caseInsensitive(true))
                        .filter(QueryBuilders.termQuery(Constants.MODEL, model));

                if (!versions.contains("*")) {
                    pairClause.filter(QueryBuilders.termsQuery(Constants.VERSION, versions));
                }

                cveBoolQuery.should(pairClause);
            }

            cveBoolQuery.minimumShouldMatch(1);
            keyedFilters.add(new FiltersAggregator.KeyedFilter(cveId, cveBoolQuery));
        }

        FiltersAggregator.KeyedFilter[] filtersArray = keyedFilters.toArray(new FiltersAggregator.KeyedFilter[0]);
        FiltersAggregationBuilder filtersAgg = AggregationBuilders.filters("cve_buckets", filtersArray);


        TermsAggregationBuilder vendorAgg = AggregationBuilders.terms("unique_vendors")
                .field(Constants.VENDOR )
                .size(10000);

        TermsAggregationBuilder modelAgg = AggregationBuilders.terms("unique_models")
                .field(Constants.MODEL )
                .size(10000);


        filtersAgg.subAggregation(vendorAgg);
        filtersAgg.subAggregation(modelAgg);
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder()
                .size(0)
                .aggregation(filtersAgg);

        SearchRequest searchRequest = new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());
        searchRequest.source(sourceBuilder);

        SearchResponse response;
        try {
            response = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
        } catch (IOException e) {
            throw new RuntimeException("Error executing Elasticsearch query", e);
        }

        ParsedFilters parsedFilters = response.getAggregations().get("cve_buckets");

        Map<String, Map<String, Object>> result = new LinkedHashMap<>();

        for (Filters.Bucket bucket : parsedFilters.getBuckets()) {
            String cveId = bucket.getKeyAsString();
            long count = bucket.getDocCount();


            ParsedStringTerms vendorTerms = bucket.getAggregations().get("unique_vendors");
            Set<String> vendors = vendorTerms.getBuckets().stream()
                    .map(Terms.Bucket::getKeyAsString)
                    .sorted(String.CASE_INSENSITIVE_ORDER).collect(Collectors.toSet());


            ParsedStringTerms modelTerms = bucket.getAggregations().get("unique_models");
            Set<String> models = modelTerms.getBuckets().stream()
                    .map(Terms.Bucket::getKeyAsString)
                    .sorted(String.CASE_INSENSITIVE_ORDER).collect(Collectors.toSet());

            Map<String, Object> cveResult = new HashMap<>();
            cveResult.put(Constants.TOTAL_COUNT, count);
            cveResult.put(Constants.VENDORS, vendors);
            cveResult.put(Constants.MODELS, models);
            result.put(cveId, cveResult);
        }

        return result;
    }


    private void validateCsvUploadCompleted(String uniqueId) {
        if (!isCsvUploadCompletedSuccessfully(uniqueId)) {
            throw new CatsCustomException(
                    new IllegalStateException("CSV upload is in progress. Please wait."),
                    HttpStatus.ACCEPTED.toString(),
                    "csv.upload.not.completed"
            );
        }
    }
    public ResponseDTO dropDownCveheader(String headerKey, String searchKey, String afterSearchKey) {
        Map<String, Object> responsedto = new HashMap<>();
        String nextAfterSearchKey = null;

        SearchRequest request = new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());
        SearchSourceBuilder sorceBuilder = new SearchSourceBuilder();
        if (searchKey != null && !searchKey.isBlank()) {
            sorceBuilder.query(
                    QueryBuilders.wildcardQuery(
                            headerKey,
                            searchKey.toLowerCase() + "*"
                    ).caseInsensitive(true)
            );
        }
        TermsValuesSourceBuilder source = new TermsValuesSourceBuilder(Constants.CSV_HEADER_KEY_VALUE).field(headerKey);

        CompositeAggregationBuilder compositeAgg = AggregationBuilders.composite(Constants.VALUE_LIST, List.of(source))
                .size(20);
        if (afterSearchKey != null && !afterSearchKey.isBlank()) {
            Map<String, Object> afterKeyMap = new HashMap<>();
            afterKeyMap.put(Constants.CSV_HEADER_KEY_VALUE, afterSearchKey);
            compositeAgg.aggregateAfter(afterKeyMap);
        }
        sorceBuilder.aggregation(compositeAgg);
        request.source(sorceBuilder);

        SearchResponse response;
        try {
            response = restHighLevelClient.search(request, RequestOptions.DEFAULT);
        } catch (IOException ex) {
            throw new ElasticCustomException(ex, HttpStatus.BAD_REQUEST.toString(), "connection.error");
        }

        ParsedComposite agg = response.getAggregations().get(Constants.VALUE_LIST);
        List<String> values = new ArrayList<>();
        for (ParsedComposite.ParsedBucket bucket : agg.getBuckets()) {
            values.add(bucket.getKey().get(Constants.CSV_HEADER_KEY_VALUE).toString());
        }
        responsedto.put(Constants.CSV_HEADER_KEY_VALUE, values);
        Map<String, Object> afterKeyMap = agg.afterKey();
        if (afterKeyMap != null && afterKeyMap.containsKey(Constants.CSV_HEADER_KEY_VALUE)) {
            nextAfterSearchKey = afterKeyMap.get(Constants.CSV_HEADER_KEY_VALUE).toString();
        }
        responsedto.put(Constants.AFTER_SEARCH_KEY, nextAfterSearchKey);

        return new ResponseDTO(true, responsedto, null);
    }

    public ResponseDTO getSeverityKpiCounts() {

        SearchRequest request = new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());

        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.size(0)
                .trackTotalHits(true);

        TermsAggregationBuilder severityAgg = AggregationBuilders.terms(Constants.SEVERITY_COUNT).field(Constants.BASE_SEVERITY);

        sourceBuilder.aggregation(severityAgg);
        request.source(sourceBuilder);

        SearchResponse response;
        try {
            response = restHighLevelClient.search(request, RequestOptions.DEFAULT);
        } catch (IOException ex) {
            throw new ElasticCustomException(ex, HttpStatus.BAD_REQUEST.toString(), "connection.error");
        }

        Map<String, Long> severityMap = new HashMap<>();

        ParsedStringTerms severityTerms = response.getAggregations().get(Constants.SEVERITY_COUNT);

        if (severityTerms != null) {
            for (Terms.Bucket bucket : severityTerms.getBuckets()) {
                severityMap.put(bucket.getKeyAsString(), bucket.getDocCount());
            }
        }

        long totalCount = response.getHits().getTotalHits().value;

        Map<String, Long> responseDto = new HashMap<>();
        responseDto.put(Constants.TOTAL_CSV_COUNT, totalCount);
        responseDto.put(Constants.CRITICAL, severityMap.getOrDefault(Constants.SEVERITY_CRITICAL_VALUE, 0L));
        responseDto.put(Constants.HIGH, severityMap.getOrDefault(Constants.SEVERITY_HIGH_VALUE, 0L));
        responseDto.put(Constants.MEDIUM, severityMap.getOrDefault(Constants.SEVERITY_MEDIUM_VALUE, 0L));
        responseDto.put(Constants.LOW, severityMap.getOrDefault(Constants.SEVERITY_LOW_VALUE, 0L));

        return new ResponseDTO(true, responseDto, null);
    }
    public void downloadCvesAsCsv(HttpServletResponse response, List<String> cveIds) {

        String fileName = "cve-data-" + LocalDate.now() + ".csv";

        response.setContentType(Constants.OCTET_STREAM);
        response.setCharacterEncoding(Constants.CSV_ENCODING);
        response.setHeader(
                Constants.CONTENT_DISPOSITION,
                "attachment; filename=\"" + fileName + "\""
        );

        try (OutputStream out = response.getOutputStream();
             PrintWriter writer = new PrintWriter(new OutputStreamWriter(out, StandardCharsets.UTF_8))) {
            writer.println(
                    Constants.CVE_HEADER_FILE
            );

            streamCveDataFromElasticsearch(writer, cveIds);

            writer.flush();

        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error generating CVE CSV: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "download.cve.csv.error"
            );
        }
    }

    private void streamCveDataFromElasticsearch(PrintWriter writer, List<String> cveIds) {

        SearchRequest searchRequest =
                new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());

        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.size(1000);
        sourceBuilder.sort(Constants.TIME_STAMP, SortOrder.ASC);

        if (cveIds != null && !cveIds.isEmpty()) {
            sourceBuilder.query(
                    QueryBuilders.termsQuery(Constants.CVE_ID, cveIds)
            );
        } else {
            sourceBuilder.query(QueryBuilders.matchAllQuery());
        }

        searchRequest.source(sourceBuilder);
        searchRequest.scroll(TimeValue.timeValueMinutes(1));

        try {
            SearchResponse response =
                    restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);

            String scrollId = response.getScrollId();
            SearchHit[] hits = response.getHits().getHits();

            while (hits != null && hits.length > 0) {

                for (SearchHit hit : hits) {
                    Map<String, Object> src = hit.getSourceAsMap();
                    CveVulnerabilityDTO cveVulnerabilityDTO = objectMapper.convertValue(src, CveVulnerabilityDTO.class);

                    VersionModelDetailsDTO affectedDeviceCounts = getAffectedDevices(cveVulnerabilityDTO.getVendorModel());

                    Set<String> allowedVendors = affectedDeviceCounts.getVendors()
                            .stream()
                            .map(String::toLowerCase)
                            .collect(Collectors.toSet());

                    Set<String> allowedModels = affectedDeviceCounts.getModels()
                            .stream()
                            .map(String::toLowerCase)
                            .collect(Collectors.toSet());

                    writer.println(
                            escapeCsv(String.valueOf(src.getOrDefault(Constants.CVE_ID, ""))) + "," +
                                    escapeCsv(String.valueOf(affectedDeviceCounts.getCount())) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.PUBLISHED_DATE, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.LAST_MODIFIED_DATE, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.VULN_STATUS, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.DESCRIPTION, ""))) + "," +
                                    escapeCsv(String.valueOf(src.getOrDefault(Constants.BASE_SCORE, ""))) + "," +
                                    escapeCsv(String.valueOf(src.getOrDefault(Constants.BASE_SEVERITY, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.ATTACK_VECTOR, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.ATTACK_COMPLEXITY, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.PRIVILEGES_REQUIRED, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.USER_INTERACTION, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.SCOPE, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.CONFIDENTIALITY_IMPACT, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.INTEGRITY_IMPACT, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.AVAILABILITY_IMPACT, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.TIME_STAMP, ""))) + "," +
//                    	    escapeCsv(String.valueOf(src.getOrDefault(Constants.CWE, ""))) + "," +
//                    	    csvList(src.get(Constants.AFFECTED_VERSION)) + "," +
                                    csvList(allowedVendors) + "," +
                                    csvList(allowedModels)

//                    	    + "," +
//                    	    csvList(src.get(Constants.CRITERIA)) + "," +
//                    	    escapeCsv(
//                    	        ((List<Map<String, Object>>) src.getOrDefault(Constants.VENDOR_MODEL, Collections.emptyList()))
//                    	            .stream()
//                    	            .map(vm ->
//                    	                vm.getOrDefault(Constants.VENDOR, "") + ":" +
//                    	                vm.getOrDefault(Constants.MODEL, "") + ":" +
//                    	                vm.getOrDefault(Constants.VERSION, "")
//                    	            )
//                    	            .filter(s -> !s.equals("::"))
//                    	            .distinct()
//                    	            .collect(Collectors.joining(","))
//                    	    )
                    );

                }

                SearchScrollRequest scrollRequest = new SearchScrollRequest(scrollId);
                scrollRequest.scroll(TimeValue.timeValueMinutes(1));

                response = restHighLevelClient.scroll(scrollRequest, RequestOptions.DEFAULT);
                scrollId = response.getScrollId();
                hits = response.getHits().getHits();
            }

            if (scrollId != null) {
                ClearScrollRequest clearScrollRequest = new ClearScrollRequest();
                clearScrollRequest.addScrollId(scrollId);
                restHighLevelClient.clearScroll(clearScrollRequest, RequestOptions.DEFAULT);
            }

        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error streaming CVE data: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "elasticsearch.stream.error"
            );
        }
    }
    private String csvList(Set value) {

        return escapeCsv(
                ((Set<String>) value)
                        .stream()
                        .map(String::valueOf)
                        .collect(Collectors.joining(","))
        );

    }

    @Override
    public ResponseDTO getCveDetails(String cveId) {
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.query(
                QueryBuilders.termQuery(Constants.CVE_ID, cveId).caseInsensitive(true)
        );
        searchRequest.source(sourceBuilder);
        SearchResponse searchResponse = null;
        try {
            searchResponse = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching data from Elasticsearch: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.fetch.data"
            );
        }
        SearchHit[] hits = searchResponse.getHits().getHits();
        if(searchResponse.getHits().getTotalHits().value == 0) throw new CatsCustomException(new IllegalArgumentException("Invalid CVE id"), HttpStatus.BAD_REQUEST.toString(), "data.does.not.exist");

        CveVulnerabilityDTO cveVulnerabilityDTO = objectMapper.convertValue(hits[0].getSourceAsMap(), CveVulnerabilityDTO.class);

        CveDetailsDTO cveDetailsDTO = new CveDetailsDTO();
        BeanUtils.copyProperties(cveVulnerabilityDTO, cveDetailsDTO);

        cveDetailsDTO.setSeverity(cveVulnerabilityDTO.getBaseSeverity());
        cveDetailsDTO.setPublishedDate(LocalDateAndTimeUtils.localDateAndTime_15(cveVulnerabilityDTO.getPublishedDate()));
        cveDetailsDTO.setLastUpdated(LocalDateAndTimeUtils.localDateAndTime_15(cveVulnerabilityDTO.getLastModifiedDate()));

        VersionModelDetailsDTO affectedDeviceCounts = getAffectedDevices(cveVulnerabilityDTO.getVendorModel());
        Object countObj = affectedDeviceCounts.getCount();
        Set<String> allowedVendors = affectedDeviceCounts.getVendors()
                .stream()
                .map(String::toLowerCase)
                .collect(Collectors.toSet());

        Set<String> allowedModels = affectedDeviceCounts.getModels()
                .stream()
                .map(String::toLowerCase)
                .collect(Collectors.toSet());

        cveDetailsDTO.setHost(((Number) countObj).longValue());
        cveDetailsDTO.setVendors(new HashSet<>(allowedVendors));
        cveDetailsDTO.setModels(new HashSet<> (allowedModels));

        Map<String, Object> vendorModelVersions = affectedDeviceCounts.getVendorModelVersions();

        List<CveDetailsDTO.AffectedPlatform> affectedPlatforms = vendorModelVersions.entrySet()
                .stream()
                .map(entry -> {
                    CveDetailsDTO.AffectedPlatform affectedPlatform = new CveDetailsDTO.AffectedPlatform();
                    String[] parts = entry.getKey().split("\\|");
                    String vendor = parts[0];
                    String model = parts[1];

                    return new CveDetailsDTO.AffectedPlatform(vendor, model, (List<String>)entry.getValue());
                }).toList();


        cveDetailsDTO.setAffectedPlatforms(affectedPlatforms);

        return new ResponseDTO(true,cveDetailsDTO,null);
    }



//	private VersionModelDetailsDTO getAffectedDevices(Set<CveProductDTO> vulnerableProducts) {
//		if (vulnerableProducts == null || vulnerableProducts.isEmpty()) {
//			return new VersionModelDetailsDTO();
//		}
//
//		BoolQueryBuilder mainQuery = QueryBuilders.boolQuery().minimumShouldMatch(1);
//
//		for (CveProductDTO p : vulnerableProducts) {
//			if (p.getVendor() == null || p.getModel() == null) continue;
//
//			String vendor = p.getVendor().trim();
//			String model = p.getModel().trim();
//			String version = StringUtils.defaultIfBlank(p.getVersion(), "*").trim();
//
//			BoolQueryBuilder clause = QueryBuilders.boolQuery()
//					.filter(QueryBuilders.termQuery(Constants.VENDOR, vendor))
//					.filter(QueryBuilders.termQuery(Constants.MODEL, model));
//
//			if (!"*".equals(version)) {
//				clause.filter(QueryBuilders.termQuery(Constants.VERSION, version));
//			}
//
//			mainQuery.should(clause);
//		}
//
//		if (mainQuery.should().isEmpty()) {
//			return new VersionModelDetailsDTO();
//		}
//
//		SearchSourceBuilder source = new SearchSourceBuilder()
//				.size(0)
//				.query(mainQuery);
//
//		source.aggregation(
//				AggregationBuilders.cardinality(Constants.COUNT)
//						.field(Constants.ID)
//		);
//
//		source.aggregation(
//				AggregationBuilders.terms(Constants.VENDOR_MODEL_VERSIONS_AGG)
//						.script(ElasticIndexUtil.getVendorModelVersionsScript())
//						.size(10000)
//						.subAggregation(
//								AggregationBuilders.terms(Constants.REAL_VERSIONS)
//										.field(Constants.VERSION)
//										.size(10000)
//						)
//		);
//
//		try {
//			SearchResponse resp = restHighLevelClient.search(
//					new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue()).source(source),
//					RequestOptions.DEFAULT
//			);
//
//			long count = ((Cardinality) resp.getAggregations().get(Constants.COUNT)).getValue();
//
//			Terms byVmAgg = resp.getAggregations().get(Constants.VENDOR_MODEL_VERSIONS_AGG);
//
//			Map<String, Object> vendorModelVersions = new LinkedHashMap<>();
//			Set<String> vendors = new LinkedHashSet<>();
//			Set<String> models = new LinkedHashSet<>();
//
//			for (Terms.Bucket bucket : byVmAgg.getBuckets()) {
//				String vmKey = bucket.getKeyAsString();
//
//				Terms versionsAgg = bucket.getAggregations().get(Constants.REAL_VERSIONS);
//
//				List<String> versions = versionsAgg.getBuckets().stream()
//						.map(b -> b.getKeyAsString())
//						.filter(v -> !v.isBlank())
//						.sorted()
//						.toList();
//
//				vendorModelVersions.put(vmKey, versions);
//
//				String[] parts = vmKey.split("\\|", 2);
//				if (parts.length == 2) {
//					vendors.add(parts[0]);
//					models.add(parts[1]);
//				}
//			}
//
//			return   new VersionModelDetailsDTO(new HashSet<>(vendors).stream().sorted(String.CASE_INSENSITIVE_ORDER).collect(Collectors.toSet()),
//					  new HashSet<>(models).stream().sorted(String.CASE_INSENSITIVE_ORDER).collect(Collectors.toSet()), count, vendorModelVersions);
//
//
//		} catch (Exception e) {
//			log.error("Failed to count affected devices for CVE", e);
//			return new VersionModelDetailsDTO(Set.of(),Set.of(),0,Map.of());
//		}
//	}



    private VersionModelDetailsDTO getAffectedDevices(Set<CveProductDTO> vulnerableProducts) {
        if (vulnerableProducts == null || vulnerableProducts.isEmpty()) {
            return new VersionModelDetailsDTO();
        }

        Set<String> vendors = new HashSet<>();
        Set<String> models = new HashSet<>();
        Set<String> versions = new HashSet<>();
        boolean hasWildcardVersion = false;

        for (CveProductDTO p : vulnerableProducts) {
            if (p.getVendor() == null || p.getModel() == null) {
                continue;
            }

            vendors.add(p.getVendor().trim());
            models.add(p.getModel().trim());

            String version = StringUtils.defaultIfBlank(p.getVersion(), "*").trim();
            if ("*".equals(version)) {
                hasWildcardVersion = true;
            } else {
                versions.add(version);
            }
        }

        if (vendors.isEmpty() || models.isEmpty()) {
            return new VersionModelDetailsDTO();
        }

        BoolQueryBuilder mainQuery = QueryBuilders.boolQuery()
                .filter(QueryBuilders.termsQuery(Constants.VENDOR, vendors))
                .filter(QueryBuilders.termsQuery(Constants.MODEL, models));

        if (!hasWildcardVersion && !versions.isEmpty()) {
            mainQuery.filter(QueryBuilders.termsQuery(Constants.VERSION, versions));
        }

        SearchSourceBuilder source = new SearchSourceBuilder()
                .size(0)
                .query(mainQuery);

        source.aggregation(
                AggregationBuilders.cardinality(Constants.COUNT)
                        .field(Constants.ID)
        );

        source.aggregation(
                AggregationBuilders.terms(Constants.VENDOR_MODEL_VERSIONS_AGG)
                        .script(ElasticIndexUtil.getVendorModelVersionsScript())
                        .size(10000)
                        .subAggregation(
                                AggregationBuilders.terms(Constants.REAL_VERSIONS)
                                        .field(Constants.VERSION)
                                        .size(10000)
                        )
        );

        try {
            SearchResponse resp = restHighLevelClient.search(
                    new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue()).source(source),
                    RequestOptions.DEFAULT
            );

            long count = ((Cardinality) resp.getAggregations()
                    .get(Constants.COUNT)).getValue();

            Terms byVmAgg = resp.getAggregations()
                    .get(Constants.VENDOR_MODEL_VERSIONS_AGG);

            Map<String, Object> vendorModelVersions = new LinkedHashMap<>();
            Set<String> vendorSet = new LinkedHashSet<>();
            Set<String> modelSet = new LinkedHashSet<>();

            for (Terms.Bucket bucket : byVmAgg.getBuckets()) {
                String vmKey = bucket.getKeyAsString();

                Terms versionsAgg = bucket.getAggregations()
                        .get(Constants.REAL_VERSIONS);

                List<String> realVersions = versionsAgg.getBuckets().stream()
                        .map(Terms.Bucket::getKeyAsString)
                        .filter(v -> !v.isBlank())
                        .sorted()
                        .toList();

                vendorModelVersions.put(vmKey, realVersions);

                String[] parts = vmKey.split("\\|", 2);
                if (parts.length == 2) {
                    vendorSet.add(parts[0]);
                    modelSet.add(parts[1]);
                }
            }

            return new VersionModelDetailsDTO(
                    vendorSet.stream().sorted(String.CASE_INSENSITIVE_ORDER).collect(Collectors.toSet()),
                    modelSet.stream().sorted(String.CASE_INSENSITIVE_ORDER).collect(Collectors.toSet()),
                    count,
                    vendorModelVersions
            );

        } catch (Exception e) {
            log.error("Failed to count affected devices for CVE", e);
            return new VersionModelDetailsDTO(Set.of(),Set.of(),0,Map.of());
        }
    }



    @Override
    public ResponseDTO getAffectedDevices(String cveId, int page, int size) {
        Map<String,Object> response = new HashMap<>();
        SearchRequest cveSearchRequest =
                new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());

        SearchSourceBuilder cveSourceBuilder = new SearchSourceBuilder()
                .query(QueryBuilders.termQuery(Constants.CVE_ID, cveId))
                .size(1)
                .fetchSource(
                        new String[]{"vendorModel.vendor", "vendorModel.model"},
                        null
                );

        cveSearchRequest.source(cveSourceBuilder);

        SearchResponse cveSearchResponse;
        try {
            cveSearchResponse =
                    restHighLevelClient.search(cveSearchRequest, RequestOptions.DEFAULT);
        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching CVE data: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.fetch.data"
            );
        }

        SearchHit[] cveHits = cveSearchResponse.getHits().getHits();
        if (cveHits.length == 0) {
            response.put(Constants.ROWS,Collections.emptyList());
            response.put(Constants.TOTAL_COUNT,0);
            return new ResponseDTO(true, response, null);
        }

        CveVulnerabilityDTO cveDto =
                objectMapper.convertValue(
                        cveHits[0].getSourceAsMap(),
                        CveVulnerabilityDTO.class
                );

        if (cveDto.getVendorModel() == null || cveDto.getVendorModel().isEmpty()) {
            return new ResponseDTO(true, Collections.emptyList(), null);
        }


        BoolQueryBuilder affectedDeviceQuery = QueryBuilders.boolQuery();

        Set<String> dedupe = new HashSet<>();

        cveDto.getVendorModel().forEach(vm -> {
            String key = vm.getVendor() + "|" + vm.getModel();
            if (!dedupe.add(key)) {
                return;
            }

            affectedDeviceQuery.should(
                    QueryBuilders.boolQuery()
                            .filter(QueryBuilders.termQuery(Constants.VENDOR, vm.getVendor()).caseInsensitive(true))
                            .filter(QueryBuilders.termQuery(Constants.MODEL, vm.getModel()).caseInsensitive(true))
            );
        });

        affectedDeviceQuery.minimumShouldMatch(1);

        SearchRequest affectedDeviceSearchRequest =
                new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());

        SearchSourceBuilder affectedDeviceSourceBuilder = new SearchSourceBuilder()
                .query(affectedDeviceQuery)
                .from(page * size)
                .size(size)
                .trackTotalHits(true);

        affectedDeviceSearchRequest.source(affectedDeviceSourceBuilder);

        SearchResponse affectedSearchResponse;
        try {
            affectedSearchResponse =
                    restHighLevelClient.search(
                            affectedDeviceSearchRequest, RequestOptions.DEFAULT);
        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching affected devices: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.fetch.data"
            );
        }


        List<AffectedDeviceResponseDTO> affectedDevices = new ArrayList<>();
        for (SearchHit deviceHit : affectedSearchResponse.getHits().getHits()) {
            AffectedDeviceResponseDTO affectedDeviceResponseDTO = new AffectedDeviceResponseDTO();
            affectedDeviceResponseDTO.setDeviceName((String) deviceHit.getSourceAsMap().get(Constants.MODEL));
            affectedDeviceResponseDTO.setHost((String) deviceHit.getSourceAsMap().get(Constants.HOST));
            affectedDeviceResponseDTO.setVersion((String) deviceHit.getSourceAsMap().get(Constants.VERSION));
            affectedDeviceResponseDTO.setIp((String) deviceHit.getSourceAsMap().get(Constants.IP));
            affectedDevices.add(affectedDeviceResponseDTO);
        }

        response.put(Constants.ROWS,affectedDevices);
        response.put(Constants.TOTAL_COUNT,affectedSearchResponse.getHits().getTotalHits().value);
        return new ResponseDTO(true, response, null);
    }

    @Override
    public void downloadCsvUploadedData(HttpServletResponse response,
                                        SelectedDownloadRequestDTO ids) {

        Set<String> shaKeys = ids.getUniqueIds();
        final Scroll scroll = new Scroll(TimeValue.timeValueMinutes(2));

        response.setContentType(Constants.OCTET_STREAM);
        response.setHeader(
                "Content-Disposition",
                "attachment; filename=vendor_device_details.csv"
        );

        try (PrintWriter writer = response.getWriter()) {

            writer.println("vendor,model,version,ip,host");

            SearchRequest searchRequest =
                    new SearchRequest(IndicesEnum.VENDOR_DEVICE_DETAILS.getValue());

            searchRequest.scroll(scroll);

            SearchSourceBuilder sourceBuilder = new SearchSourceBuilder()
                    .size(5_000)
                    .fetchSource(
                            new String[]{Constants.VENDOR, Constants.MODEL, Constants.VERSION, Constants.IP, Constants.HOST},
                            new String[]{Constants.SHA_KEY}
                    );

            if (shaKeys != null && !shaKeys.isEmpty()) {
                sourceBuilder.query(
                        QueryBuilders.termsQuery(Constants.SHA_KEY, shaKeys)
                );
            } else {
                sourceBuilder.query(QueryBuilders.matchAllQuery());
            }

            searchRequest.source(sourceBuilder);

            SearchResponse searchResponse =
                    restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);

            String scrollId = searchResponse.getScrollId();
            SearchHit[] hits = searchResponse.getHits().getHits();

            while (hits != null && hits.length > 0) {

                for (SearchHit hit : hits) {
                    Map<String, Object> source = hit.getSourceAsMap();

                    DashboardCVEDTO dto =fromMap(source);
                    writer.println(
                            escapeCsv(dto.getVendor()) + "," +
                                    escapeCsv(dto.getModel()) + "," +
                                    escapeCsv(dto.getVersion()) + "," +
                                    escapeCsv(dto.getIp()) + "," +
                                    escapeCsv(dto.getHost()) + "," +
                                    escapeCsv(dto.getStatus()) + "," +
                                    escapeCsv(dto.getErrorMessage())
                    );

                }

                writer.flush();

                SearchScrollRequest scrollRequest =
                        new SearchScrollRequest(scrollId);
                scrollRequest.scroll(scroll);

                searchResponse = restHighLevelClient.scroll(
                        scrollRequest, RequestOptions.DEFAULT);

                scrollId = searchResponse.getScrollId();
                hits = searchResponse.getHits().getHits();
            }

            ClearScrollRequest clearScrollRequest = new ClearScrollRequest();
            clearScrollRequest.addScrollId(scrollId);
            restHighLevelClient.clearScroll(
                    clearScrollRequest, RequestOptions.DEFAULT);

        } catch (IOException e) {
            throw new CatsCustomException(
                    new IllegalArgumentException("Error downloading CSV: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.download.csv"
            );
        }
    }


    /**
     * This method is used to get the last updated sync
     * @return ResponseDTO with time stamp of last updated sync
     */
    @Override
    public ResponseDTO lastUpdatedSync() {
        SearchRequest searchRequest = new SearchRequest(IndicesEnum.CVE_VULNERABILITIES.getValue());
        SearchSourceBuilder sourceBuilder = new SearchSourceBuilder();
        sourceBuilder.fetchSource(Constants.TIME_STAMP, null);

        sourceBuilder.sort(Constants.TIME_STAMP, SortOrder.DESC);

        sourceBuilder.size(1);
        sourceBuilder.query(QueryBuilders.matchAllQuery());

        searchRequest.source(sourceBuilder);

        try {
            SearchResponse response = restHighLevelClient.search(searchRequest, RequestOptions.DEFAULT);
            SearchHit[] hits = response.getHits().getHits();

            if (hits.length > 0) {
                Map<String, Object> source = hits[0].getSourceAsMap();

                Object timestampObj = source.get(Constants.TIME_STAMP);

                if (timestampObj != null) {

                    String formattedTimestamp =LocalDateAndTimeUtils.localDateAndTime_16(timestampObj.toString());

                    return new ResponseDTO(true, Map.of(Constants.LATEST_INGESTION_TIMESTAMP, formattedTimestamp), null);
                }

            }
            return new ResponseDTO(true, Map.of(Constants.LATEST_INGESTION_TIMESTAMP, ""),null );
        } catch (IOException e) {
            logger.error("Error fetching affected devices: " + e.getMessage());
            throw new CatsCustomException(
                    new IllegalArgumentException("Error fetching affected devices: " + e.getMessage()),
                    HttpStatus.INTERNAL_SERVER_ERROR.toString(),
                    "unable.to.fetch.data"
            );
        }
    }

}








