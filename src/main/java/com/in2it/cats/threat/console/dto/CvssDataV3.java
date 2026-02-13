package com.in2it.cats.threat.console.dto;



import lombok.Data;
@Data
public class CvssDataV3 {
	private double baseScore;
	private String baseSeverity;
	private String attackVector;
	private String attackComplexity;
	private String privilegesRequired;
	private String userInteraction;
	private String scope;
	private String confidentialityImpact;
    private String integrityImpact;
    private String availabilityImpact;
}
