package com.in2it.cats.threat.console.dto;

import lombok.Data;

@Data
public class CvssMetricV2 {
    private CvssData cvssData;
    private String baseSeverity;
}