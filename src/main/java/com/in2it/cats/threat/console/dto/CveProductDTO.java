package com.in2it.cats.threat.console.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@AllArgsConstructor
@NoArgsConstructor
@Data
public class CveProductDTO {

    private String vendor;
    private String model;
    private String version;
}
