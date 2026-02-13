package com.in2it.cats.threat.console.controller;


import java.util.HashMap;
import java.util.UUID;

import org.apache.commons.fileupload.FileUploadException;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.validation.annotation.Validated;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.multipart.MultipartFile;

import com.in2it.cats.threat.console.configuration.UUIDUtils;
import com.in2it.cats.threat.console.constant.Constants;
import com.in2it.cats.threat.console.dto.CVERecordJsonDTO;
import com.in2it.cats.threat.console.dto.CveDownloadRequest;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.dto.SelectedDownloadRequestDTO;
import com.in2it.cats.threat.console.exception.CatsCustomException;
import com.in2it.cats.threat.console.service.DashboardCVEService;
import com.in2it.cats.threat.console.service.NvdCveService;

import io.swagger.v3.oas.annotations.Operation;
import io.swagger.v3.oas.annotations.security.SecurityRequirement;
import io.swagger.v3.oas.annotations.tags.Tag;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;


@RestController
@RequestMapping("/dashboard")
@CrossOrigin("*")
@SecurityRequirement(name = "Cats threat-console-Service")
@Validated
@RequiredArgsConstructor
@Tag(name = "Dashboard CVE")
public class DashboardCVEController {
    private final DashboardCVEService dashboardCVEService;
    private final NvdCveService nvdCveService;
    @Operation(summary = "${download.template}")
    @GetMapping(value = "/download-csv-template", produces = "text/csv")
    public void downloadCsvTemplate(HttpServletResponse response) {
        dashboardCVEService.downloadCsvTemplate(response);
    }
    
    @Operation(summary = "${upload.csvFile}")
    @PostMapping(value = "/upload-csv-file", consumes = { MediaType.MULTIPART_FORM_DATA_VALUE })
    public ResponseEntity<ResponseDTO> uploadCsvFile(@RequestParam(required = true,name = "File") MultipartFile csvFile) throws Exception {
    	if (csvFile==null || csvFile.isEmpty()) {
			throw new CatsCustomException(new FileUploadException("Upload failed"), HttpStatus.BAD_REQUEST.toString(), "file.uploading.error");
		}
    	if (!csvFile.getOriginalFilename().toLowerCase().endsWith(".csv")) {
            throw new CatsCustomException(new FileUploadException("Upload failed"), HttpStatus.BAD_REQUEST.toString(), "file.uploading.error.invalid.format");
        }
    	byte[] fileBytes = csvFile.getBytes();
	    String uuid = UUIDUtils.generateId();
	    dashboardCVEService.processRecordsWithCsv(fileBytes, uuid);
	    HashMap<String, Object> response = new HashMap<>();
	    response.put("uuid", uuid);
	    response.put("message", "CSV Uploaded");
    	return ResponseEntity.ok(new ResponseDTO(true, response , null));
    }
    
    @Operation(summary = "${submit.form}")
    @PostMapping(value = "/submit-form", consumes = MediaType.APPLICATION_JSON_VALUE)
    public ResponseEntity<ResponseDTO> submitForm(@RequestBody(required = true) @Valid CVERecordJsonDTO recordJsonDto) {
 
        String uuid = UUID.randomUUID().toString();
        dashboardCVEService.processRecordsWithJson(recordJsonDto, uuid);
        HashMap<String, Object> response = new HashMap<>();
	    response.put("uuid", uuid);
	    response.put("message", "Form Submitted");
    	return ResponseEntity.ok(new ResponseDTO(true, response , null));
    }
    
    @Operation(summary = "${cveData.upload.status}")
    @GetMapping("/cveData-upload-status")
    public ResponseEntity<?> getStatus(@RequestParam(name="uuid",required = true) String uuid) {
    	ResponseDTO responseDTO = dashboardCVEService.getStatus(uuid);
        return ResponseEntity.ok(responseDTO);
    }
    
    
    @Operation(summary = "${proceed.successRecords}")
    @PostMapping(value = "/proceed-valid-rows")
    public ResponseEntity<ResponseDTO> proceedDataWithValidRows(@RequestParam(name="uniqueId",required = true) String uuid) {
    	dashboardCVEService.proceedDataWithValidRowsAsync(uuid);
    	
    	HashMap<String, Object> response = new HashMap<>();
	    response.put("uuid", uuid);
	    response.put("message", "Data transferred successfully");
    	return ResponseEntity.ok(new ResponseDTO(true, response , null));
    }
    
    
    
    @Operation(summary = "${download.all.cve.data.as.csv}")
    @GetMapping(value = "/download-all-csv", produces = "text/csv")
    public void downloadAllDataAsCsv(HttpServletResponse response, @RequestParam String uniqueId) {
        dashboardCVEService.downloadAllDataAsCsv(response, uniqueId);
    }

    @Operation(summary = "${get.paginated.error.details}")
    @GetMapping(value = "/csv-error-details")
    public ResponseEntity<?> getPaginatedErrorDetails(@RequestParam String uniqueId, @RequestParam(required = false) String searchAfterValues) {
        return ResponseEntity.ok(dashboardCVEService.getPaginatedErrorDetails(uniqueId, searchAfterValues));
    }

    @Operation(summary = "${current.csv.progress}")
    @GetMapping(value = "/current-csv-progress")
    public ResponseEntity<?> currentCsvProgress(@RequestParam String uniqueId) {
        return ResponseEntity.ok(dashboardCVEService.currentCsvProgress(uniqueId));
    }

    @Operation(summary = "${vendor.device.details}")
    @GetMapping(value = "/vendor-device-details")
    public ResponseEntity<ResponseDTO> getVendorDeviceDetails(@RequestParam(required = false) String vendorName, @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "10") int size) {
        return ResponseEntity.ok(dashboardCVEService.getVendorDeviceDetails(vendorName, page,size));
    }


    @Operation(summary = "${cve.vulnerabilities}")
    @GetMapping(value = "/cve-vulnerabilities")
    public ResponseEntity<ResponseDTO> getCveVulnerabilities(@RequestParam(required = false) String cveId, @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "10") int size) {
        return ResponseEntity.ok(dashboardCVEService.getCveVulnerabilities(cveId, page, size));
    }

    @Operation(summary = "${get.validation.summary}")
    @GetMapping(value = "/validation-summary")
    public ResponseEntity<ResponseDTO> getValidationSummary(@RequestParam String uniqueId) {
        return ResponseEntity.ok(dashboardCVEService.getValidationSummary(uniqueId));

    }


    @Operation(summary = "${cve.details}")
    @GetMapping(value = "/cve-details")
    public ResponseEntity<ResponseDTO> getCveDetails(@RequestParam String cveId) {
        return ResponseEntity.ok(dashboardCVEService.getCveDetails(cveId));

    }

    @Operation(summary = "${affected.devices}")
    @GetMapping(value = "/affected-devices")
    public ResponseEntity<ResponseDTO> getAffectedDevices(@RequestParam String cveId, @RequestParam(defaultValue = "0") int page, @RequestParam(defaultValue = "10") int size) {
        return ResponseEntity.ok(dashboardCVEService.getAffectedDevices(cveId, page, size));
    }

    @Operation(summary = "${download.vendor.details}")
    @PostMapping(value = "/download-vendor-details", produces = "text/csv")
    public void downloadCsvUploadedData(@RequestBody SelectedDownloadRequestDTO ids, HttpServletResponse response) {
        dashboardCVEService.downloadCsvUploadedData(response,ids);
    }

    
	@Operation(summary = "${dropdown.csv.headerkey}")
    @GetMapping("/dropdown-csv-headerkey")
    public ResponseDTO dropdownCsvHeaderKey(@RequestParam(required =true) String  headerKey
    		,@RequestParam(required = false) String searchKey
    		,@RequestParam(required = false) String afterSearchKey ) {
    	return dashboardCVEService.dropDownCveheader(headerKey, searchKey,afterSearchKey);
    }
    
   @Operation(summary = "${severity.count}")
   @GetMapping("/severity-count")
   public ResponseDTO severityCount()
   {
	   return dashboardCVEService.getSeverityKpiCounts();
   }
	
	
	@Operation(summary = "${data.parser.cve}")
	@GetMapping("/data-parsers/cve")
	public void getDataParserMasters(@RequestParam String uuId) {
		nvdCveService.fetchAllCves(uuId);
	}
	
	@Operation(summary = "${download.cve.file}")
	@PostMapping(value = "/cve/download", produces = Constants.TEXT_CSV)
	public void downloadCves(
	        @RequestBody(required = false) CveDownloadRequest request,
	        HttpServletResponse response) {

	    dashboardCVEService.downloadCvesAsCsv(
	            response,
	            request != null ? request.getCveIds() : null
	    );
	}



    @Operation(summary = "${last.updated.sync}")
    @GetMapping(value = "/last-updated-sync")
    public ResponseEntity<?> lastUpdatedSync() {
        return ResponseEntity.ok(dashboardCVEService.lastUpdatedSync());
    }

}
