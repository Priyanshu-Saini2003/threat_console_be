package com.in2it.cats.threat.console.dto;

import java.util.Set;

import com.fasterxml.jackson.annotation.JsonProperty;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class SelectedDownloadRequestDTO {

    @JsonProperty("unique_ids")
    private Set<String> uniqueIds;
}
