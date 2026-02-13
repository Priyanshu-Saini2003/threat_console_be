package com.in2it.cats.threat.console.dto;

import lombok.Data;

@Data
public class CvssMax {

    private double score;
    private CvssMetricV2 v2;
    private CvssDataV3 v3;
}
