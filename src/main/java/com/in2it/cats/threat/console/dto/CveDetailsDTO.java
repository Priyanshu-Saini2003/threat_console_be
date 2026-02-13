package com.in2it.cats.threat.console.dto;

import java.util.ArrayList;
import java.util.List;
import java.util.Set;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CveDetailsDTO {

    private String cveId;
    private String severity;
    private float cvssScore;
    private long host;
    private Set<String> vendors;
    private Set<String> models;
    private float baseScore;
    private String cwe;
    private String publishedDate;
    private String lastUpdated;
    private String description;
    private String attackVector;
    private String attackComplexity;
    private String privilegesRequired;
    private String userInteraction;
    private String scope;
    private String confidentialityImpact;
    private String integrityImpact;
    private String availabilityImpact;
    private List<AffectedPlatform> AffectedPlatforms;


    @Data
    @AllArgsConstructor
    @NoArgsConstructor
    public static class AffectedPlatform{
        private String vendor;
        private String model;
        private int affectedVersionCount;
        private List<String> affectedVersions;
        private List<String> affectedSeries;

        public AffectedPlatform(String vendor, String model, List<String> versions) {
            this.vendor = vendor;
            this.model = model;
            this.affectedVersions = versions;
            this.affectedVersionCount = versions.size();
            this.affectedSeries = new ArrayList<>();
        }
    }
}
