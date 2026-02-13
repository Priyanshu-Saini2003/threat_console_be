package com.in2it.cats.threat.console.exception;

public class ElasticCustomException extends RuntimeException{

    private static final long serialVersionUID = 1L;
    private final String errorCode;
    private final String errorMsg;
    private Object[] args;

    public ElasticCustomException(Throwable cause, String errorCode, String errorMsg) {
        super(cause);
        this.errorCode = errorCode;
        this.errorMsg = errorMsg;
    }

    public ElasticCustomException(Throwable cause, String errorCode, String errorMsg, Object[] args) {
        super(cause);
        this.errorCode = errorCode;
        this.errorMsg = errorMsg;
        this.args = args;
    }

    public Object[] getArgs() {
        return args;
    }

    public String getErrorCode() {
        return errorCode;
    }

    public String getErrorMsg() {
        return errorMsg;
    }
}
