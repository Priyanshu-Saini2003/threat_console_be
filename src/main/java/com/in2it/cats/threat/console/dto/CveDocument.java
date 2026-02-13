package com.in2it.cats.threat.console.dto;

import java.util.HashSet;
import java.util.Set;

import lombok.Data;

@Data
public class CveDocument {
	private String cveId;

	private String publishedDate;
	private String lastModifiedDate;
	private String vulnStatus;
	private String description;
	private String timestamp;
	private Double baseScore;
	private String baseSeverity;
	private String attackVector;
	private String attackComplexity;
	private String privilegesRequired;
	private String userInteraction;
	private String scope;
	private String confidentialityImpact;
	private String integrityImpact;
	private String availabilityImpact;

	private String cwe;

//	private Set<String> affectedVersion = new HashSet<>();
//	private Set<String> vendors = new HashSet<>();
//	private Set<String> models = new HashSet<>();
//
//	private Set<String> criteria = new HashSet<>();
	private Set<VendorModel> vendorModel = new HashSet<>();
}
