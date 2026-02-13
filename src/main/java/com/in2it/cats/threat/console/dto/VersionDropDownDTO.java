package com.in2it.cats.threat.console.dto;

import com.fasterxml.jackson.annotation.JsonProperty;

import lombok.Data;

@Data
public class VersionDropDownDTO {

    @JsonProperty("version_and_stage")
    private String versionAndStage;

    @JsonProperty("updated_by")
    private String updatedBy;

    @JsonProperty("created_on")
    private String createdOn;

    @JsonProperty("last_updated")
    private String lastUpdated;
    
    @JsonProperty("current_tag")
    private boolean isCurrent;
    
    @JsonProperty("status")
    private String status;

    @JsonProperty("pipeline_id")
    private String pipelineId;

    @JsonProperty("group_id")
    private String groupId;
}
