package com.in2it.cats.threat.console.dto;

import java.time.Instant;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;
import lombok.RequiredArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CSVStatusDataDTO {
	
	private String uuid;
	private int percentage;
	private String status;
	private String step;
	private String timestamp;
	private int rowsValidated;
	private int rowsWithError;
	private int invalidRows;
	private int missingValues;
	private int incorrectFormats;
	private int duplicateEntries;
	
	public static CSVStatusDataDTO forProgress(String uuid, int percentage, String step) {
        CSVStatusDataDTO dto = new CSVStatusDataDTO();
        dto.setUuid(uuid);
        dto.percentage = percentage;
        dto.step = step;
        long millis = System.currentTimeMillis();
        Instant instant = Instant.ofEpochMilli(millis);
        dto.timestamp = instant.toString();
        return dto;
    }
	
	public static CSVStatusDataDTO forStatus(String uuid, String status) {
        CSVStatusDataDTO dto = new CSVStatusDataDTO();
        dto.setUuid(uuid);
        dto.status = status;
        long millis = System.currentTimeMillis();
        Instant instant = Instant.ofEpochMilli(millis);
        dto.timestamp = instant.toString();
        return dto;
    }
	
	public static CSVStatusDataDTO forStatusAndProgress(String uuid, int percentage, String status, String step, int rowsValidated, int rowsWithError , int invalidRows, int duplicateEntries) {

        CSVStatusDataDTO dto = new CSVStatusDataDTO();
        dto.setUuid(uuid);
        dto.status = status;
        dto.percentage = percentage;
        dto.step = step;
        dto.rowsValidated = rowsValidated;
        dto.rowsWithError = rowsWithError;
        dto.invalidRows = invalidRows;
        dto.duplicateEntries = duplicateEntries;
        long millis = System.currentTimeMillis();
        Instant instant = Instant.ofEpochMilli(millis);
        String isoTime = instant.toString();
        dto.timestamp = isoTime;
        return dto;
    }
	
	public static CSVStatusDataDTO forProgressUpdate(String uuid, int percentage, String status, String step) {
        CSVStatusDataDTO dto = new CSVStatusDataDTO();
        dto.setUuid(uuid);
        dto.percentage = percentage;
        dto.step = step;
        long millis = System.currentTimeMillis();
        Instant instant = Instant.ofEpochMilli(millis);
        dto.timestamp = instant.toString();
        return dto;
    }

}
