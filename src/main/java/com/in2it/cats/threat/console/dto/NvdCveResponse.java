package com.in2it.cats.threat.console.dto;

import lombok.Data;

import java.util.List;

@Data
public class NvdCveResponse {
    private int resultsPerPage;
    private int startIndex;
    private int totalResults;
    private String format;
    private String version;
    private String timestamp;
    private List<Vulnerability> vulnerabilities;
}