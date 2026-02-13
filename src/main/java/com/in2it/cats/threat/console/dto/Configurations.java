package com.in2it.cats.threat.console.dto;

import lombok.Data;

import java.util.List;

@Data
public class Configurations {
    private List<Node> nodes;
}