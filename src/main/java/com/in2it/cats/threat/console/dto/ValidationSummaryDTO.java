package com.in2it.cats.threat.console.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@AllArgsConstructor
@NoArgsConstructor
public class ValidationSummaryDTO {
    private int rowsValidated;
    private int rowsWithError;
    private int invalidRows;
    private int missingValues;
    private int incorrectFormats;
    private int duplicateEntries;
}
