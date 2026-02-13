package com.in2it.cats.threat.console.dto;

import java.util.List;

import lombok.Data;

@Data
public class Weaknesses {
	private String type;
	private List<Description> description;

}
