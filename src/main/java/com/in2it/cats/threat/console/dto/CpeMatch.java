package com.in2it.cats.threat.console.dto;

import lombok.Data;

@Data
public class CpeMatch {
    private boolean vulnerable;
    private String criteria;
    private String matchCriteriaId;
}