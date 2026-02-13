package com.in2it.cats.threat.console.dto;

import java.util.List;

import jakarta.validation.constraints.NotNull;
import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class CVERecordJsonDTO {
	@NotNull(message ="Vendor is required")
    private String vendor;
	@NotNull(message ="Model is required")
    private String model;
    private String version;
    
    private List<IPHostname> ipHostName;
    
    @Data
	@AllArgsConstructor
	@NoArgsConstructor
    public static class IPHostname{
    	private String ip;
    	private String hostName;
    }
    
}
