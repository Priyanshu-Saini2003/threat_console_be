package com.in2it.cats.threat.console.dto;

import lombok.Data;

import java.util.List;

@Data
public class Node {
    private String operator;
    private boolean negate;
    private List<CpeMatch> cpeMatch;
}