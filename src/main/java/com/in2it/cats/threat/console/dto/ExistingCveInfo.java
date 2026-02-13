package com.in2it.cats.threat.console.dto;

import lombok.Data;

@Data
public class ExistingCveInfo {
	private String esId;
	private String cveId;
	private String lastModifiedDate;
}
