package com.in2it.cats.threat.console.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

import java.util.Map;
import java.util.Set;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class VersionModelDetailsDTO {
    private Set<String> models;
    private Set<String> vendors;
    private long count;
    private Map<String, Object> vendorModelVersions;
}
