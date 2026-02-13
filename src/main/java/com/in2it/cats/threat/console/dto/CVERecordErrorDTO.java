package com.in2it.cats.threat.console.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CVERecordErrorDTO {
	
	private CVERecordsHashCodedDataDTO cveRecordsHashCodedDataDTO;
	
	private CSVInvalidFieldDTO csvInvalidFieldDTO;

}
