package com.in2it.cats.threat.console.dto;

import lombok.Data;

import java.util.List;

@Data

public class Metrics {
    private List<CvssMetricV2> cvssMetricV2;
    private List<CvssMetricV31> cvssMetricV31;
    private List<CvssMetricV31> cvssMetricV30;
    
}