package com.in2it.cats.threat.console.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import lombok.Data;

@Data
public class RetentionPolicyRequestDTO {

    @JsonProperty("data_lake_id")
    private String dataLakeId;
    @JsonProperty("retention_size")
    private double retentionSize;
    @JsonProperty("retention_days")
    private int retentionDays;
    @JsonProperty("is_archival_enable")
    private boolean isArchivalEnable;
    @JsonProperty("is_update")
    private boolean isUpdate;
}
