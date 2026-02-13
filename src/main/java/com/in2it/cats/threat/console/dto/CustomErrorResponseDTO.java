package com.in2it.cats.threat.console.dto;

public class CustomErrorResponseDTO {

	private final String errorCode;
	private final Object errorMsg;
	private final String errorDescription;

	public CustomErrorResponseDTO(String errorCode, Object errorMsg,String errorDescription) {
		super();
		this.errorCode = errorCode;
		this.errorMsg = errorMsg;
		this.errorDescription = errorDescription;
	}

	public String getErrorDescription() {
		return errorDescription;
	}

	public String getErrorCode() {
		return errorCode;
	}

	public Object getErrorMsg() {
		return errorMsg;
	}

	@Override
	public String toString() {
		return "{errorCode=" + errorCode + ", errorMsg=" + errorMsg + "}";
	}

}
