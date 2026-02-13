package com.in2it.cats.threat.console.dto;

import jakarta.validation.constraints.NotBlank;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CVERecordDTO {

	@NotBlank
    private String vendor;
	@NotBlank
    private String model;
    private String version;
    private String ip;
    private String host;
}