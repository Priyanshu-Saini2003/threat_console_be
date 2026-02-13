package com.in2it.cats.threat.console.service;


import java.util.List;

import com.in2it.cats.threat.console.dto.CVERecordJsonDTO;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.dto.SelectedDownloadRequestDTO;

import jakarta.servlet.http.HttpServletResponse;

public interface DashboardCVEService {
	void downloadCsvTemplate(HttpServletResponse response);

	void processRecordsWithCsv(byte[] fileBytes, String uuid);

	void processRecordsWithJson(CVERecordJsonDTO recordJsonDto, String uuid);

	void proceedDataWithValidRowsAsync(String uuid);

	void downloadAllDataAsCsv(HttpServletResponse response, String uniqueId);

	ResponseDTO getPaginatedErrorDetails(String uniqueId, String searchAfterValues);

	ResponseDTO currentCsvProgress(String uniqueId);

	ResponseDTO getVendorDeviceDetails(String vendorName, int page, int size);

	ResponseDTO getCveVulnerabilities(String cveId, int page, int size);

	ResponseDTO getValidationSummary(String uniqueId);

	ResponseDTO getStatus(String uuid);

	ResponseDTO getCveDetails(String cveId);

	ResponseDTO getAffectedDevices(String cveId, int page, int size);

	void downloadCsvUploadedData(HttpServletResponse response, SelectedDownloadRequestDTO ids);

	ResponseDTO lastUpdatedSync();

	ResponseDTO dropDownCveheader(String headerKey, String searchKey, String afterSearchKey);

	ResponseDTO getSeverityKpiCounts();

	void downloadCvesAsCsv(HttpServletResponse response, List<String> cveIds);
}
