package com.in2it.cats.threat.console.controller;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.mockito.InjectMocks;
import org.mockito.Mock;
import org.mockito.junit.jupiter.MockitoExtension;
import org.springframework.http.ResponseEntity;
import org.springframework.web.multipart.MultipartFile;

import com.in2it.cats.threat.console.dto.CVERecordJsonDTO;
import com.in2it.cats.threat.console.dto.CveDownloadRequest;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.dto.SelectedDownloadRequestDTO;
import com.in2it.cats.threat.console.exception.CatsCustomException;
import com.in2it.cats.threat.console.service.DashboardCVEService;
import com.in2it.cats.threat.console.service.NvdCveService;
import com.in2it.cats.threat.console.serviceImpl.NvdCveServiceImpl;

import jakarta.servlet.http.HttpServletResponse;

@ExtendWith(MockitoExtension.class) 
public class DashboardCVEControllerTest {
	@InjectMocks
	private DashboardCVEController dashboardCVEController;

	@Mock
	private DashboardCVEService dashboardCVEService;

	@Mock
	private NvdCveService nvdCveService;
	@Mock
	private HttpServletResponse rHttpServletResponse;

	@Test
	void testDownloadCsvTemplate() {
		dashboardCVEController.downloadCsvTemplate(rHttpServletResponse);
	}

	@Test
	void testUploadCsvFile_success() throws Exception {

		MultipartFile file = mock(MultipartFile.class);

		when(file.isEmpty()).thenReturn(false);
		when(file.getOriginalFilename()).thenReturn("test.csv");
		when(file.getBytes()).thenReturn("id,name\n1,test".getBytes());

		ResponseEntity<ResponseDTO> response = dashboardCVEController.uploadCsvFile(file);

		assertNotNull(response);
		assertTrue(response.getBody().isSuccess());

		verify(dashboardCVEService, times(1)).processRecordsWithCsv(any(byte[].class), anyString());
	}
	
	@Test
	void testUploadCsvFile_NULLCVE() {

	    MultipartFile file = mock(MultipartFile.class);

	    when(file.isEmpty()).thenReturn(true);

	    assertThrows(CatsCustomException.class,
	            () -> dashboardCVEController.uploadCsvFile(file));

	    verify(dashboardCVEService, never())
	            .processRecordsWithCsv(any(), any());
	}

	@Test
	void testUploadCsvFile_nullFile_exception() {

	    assertThrows(CatsCustomException.class,
	            () -> dashboardCVEController.uploadCsvFile(null));

	    verify(dashboardCVEService, never())
	            .processRecordsWithCsv(any(), any());
	}


	@Test
	void testSubmitForm_success() {

		CVERecordJsonDTO dto = new CVERecordJsonDTO();

		ResponseEntity<ResponseDTO> responseEntity = dashboardCVEController.submitForm(dto);

		assertNotNull(responseEntity);
		assertTrue(responseEntity.getBody().isSuccess());

		verify(dashboardCVEService, times(1)).processRecordsWithJson(eq(dto), anyString());
	}
	
	@Test
	void testUploadCsvFile_invalidFormat_exception() {

	    MultipartFile file = mock(MultipartFile.class);

	    when(file.isEmpty()).thenReturn(false);
	    when(file.getOriginalFilename()).thenReturn("test.txt");

	    assertThrows(CatsCustomException.class,
	            () -> dashboardCVEController.uploadCsvFile(file));

	    verify(dashboardCVEService, never())
	            .processRecordsWithCsv(any(), any());
	}


	@Test
	void testGetStatus_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getStatus("123")).thenReturn(mockResponse);

		ResponseEntity<?> response = dashboardCVEController.getStatus("123");

		assertEquals(mockResponse, response.getBody());
	}

	@Test
	void testProceedDataWithValidRows_success() {

		ResponseEntity<ResponseDTO> response = dashboardCVEController.proceedDataWithValidRows("123");

		assertTrue(response.getBody().isSuccess());

		verify(dashboardCVEService, times(1)).proceedDataWithValidRowsAsync("123");
	}

	@Test
	void testDownloadAllDataAsCsv_success() {

		dashboardCVEController.downloadAllDataAsCsv(rHttpServletResponse, "123");

		verify(dashboardCVEService, times(1)).downloadAllDataAsCsv(rHttpServletResponse, "123");
	}

	@Test
	void testGetPaginatedErrorDetails_success() {
		Object mockData = new Object();
		when(dashboardCVEService.getPaginatedErrorDetails("123", null)).thenReturn(new ResponseDTO());

		ResponseEntity<?> response = dashboardCVEController.getPaginatedErrorDetails("123", null);

	}

	@Test
	void testCurrentCsvProgress_success() {

		when(dashboardCVEService.currentCsvProgress("123")).thenReturn(new ResponseDTO());

		ResponseEntity<?> response = dashboardCVEController.currentCsvProgress("123");

	}

	@Test
	void testGetVendorDeviceDetails_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getVendorDeviceDetails("cisco", 0, 10)).thenReturn(mockResponse);

		ResponseEntity<ResponseDTO> response = dashboardCVEController.getVendorDeviceDetails("cisco", 0, 10);

		assertEquals(mockResponse, response.getBody());
	}

	@Test
	void testGetCveVulnerabilities_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getCveVulnerabilities("CVE-1", 0, 10)).thenReturn(mockResponse);

		ResponseEntity<ResponseDTO> response = dashboardCVEController.getCveVulnerabilities("CVE-1", 0, 10);

		assertEquals(mockResponse, response.getBody());
	}

	@Test
	void testGetValidationSummary_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getValidationSummary("123")).thenReturn(mockResponse);

		ResponseEntity<ResponseDTO> response = dashboardCVEController.getValidationSummary("123");

		assertEquals(mockResponse, response.getBody());
	}

	@Test
	void testGetCveDetails_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getCveDetails("CVE-123")).thenReturn(mockResponse);

		ResponseEntity<ResponseDTO> response = dashboardCVEController.getCveDetails("CVE-123");

		assertEquals(mockResponse, response.getBody());
	}

	@Test
	void testGetAffectedDevices_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getAffectedDevices("CVE-1", 0, 10)).thenReturn(mockResponse);

		ResponseEntity<ResponseDTO> response = dashboardCVEController.getAffectedDevices("CVE-1", 0, 10);

		assertEquals(mockResponse, response.getBody());
	}

	@Test
	void testDownloadCsvUploadedData_success() {

		SelectedDownloadRequestDTO dto = new SelectedDownloadRequestDTO();

		dashboardCVEController.downloadCsvUploadedData(dto, rHttpServletResponse);

		verify(dashboardCVEService).downloadCsvUploadedData(rHttpServletResponse, dto);
	}

	@Test
	void testDropdownCsvHeaderKey_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.dropDownCveheader("vendor", null, null)).thenReturn(mockResponse);

		ResponseDTO response = dashboardCVEController.dropdownCsvHeaderKey("vendor", null, null);

		assertEquals(mockResponse, response);
	}

	@Test
	void testSeverityCount_success() {

		ResponseDTO mockResponse = new ResponseDTO(true, null, null);

		when(dashboardCVEService.getSeverityKpiCounts()).thenReturn(mockResponse);

		ResponseDTO response = dashboardCVEController.severityCount();

		assertEquals(mockResponse, response);
	}

	@Test
	void testGetDataParserMasters_success() {

		dashboardCVEController.getDataParserMasters("123");

		verify(nvdCveService).fetchAllCves("123"); 
	}

	@Test
	void testDownloadCves_success() {

		CveDownloadRequest request = new CveDownloadRequest();

		dashboardCVEController.downloadCves(request, rHttpServletResponse);

		verify(dashboardCVEService).downloadCvesAsCsv(eq(rHttpServletResponse), any());
	}

	@Test
	void testLastUpdatedSync_success() {

		when(dashboardCVEService.lastUpdatedSync()).thenReturn(new ResponseDTO());
 
		ResponseEntity<?> response = dashboardCVEController.lastUpdatedSync();

	}

}
