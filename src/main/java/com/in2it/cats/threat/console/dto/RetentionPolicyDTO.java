package com.in2it.cats.threat.console.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class RetentionPolicyDTO {

    @JsonProperty("retention_policy_name")
    private String retentionPolicyName;
    @JsonProperty("retention_size")
    private double retentionSize;
    @JsonProperty("retention_days")
    private int retentionDays;
    @JsonProperty("is_warehouse_index")
    private boolean isWarehouseIndex;
}
