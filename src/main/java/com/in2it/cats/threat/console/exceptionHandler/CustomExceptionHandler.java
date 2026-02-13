package com.in2it.cats.threat.console.exceptionHandler;

import java.io.FileNotFoundException;
import java.io.IOException;
import java.util.Locale;
import java.util.NoSuchElementException;

import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.elasticsearch.ElasticsearchStatusException;
import org.elasticsearch.ResourceAlreadyExistsException;
import org.elasticsearch.client.ResponseException;
import org.elasticsearch.index.IndexNotFoundException;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.context.MessageSource;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.validation.FieldError;
import org.springframework.web.HttpRequestMethodNotSupportedException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.MissingServletRequestParameterException;
import org.springframework.web.bind.annotation.ControllerAdvice;
import org.springframework.web.bind.annotation.ExceptionHandler;

import com.in2it.cats.threat.console.constant.Constants;
import com.in2it.cats.threat.console.dto.CustomErrorResponseDTO;
import com.in2it.cats.threat.console.dto.ResponseDTO;
import com.in2it.cats.threat.console.exception.CatsCustomException;
import com.in2it.cats.threat.console.exception.CatsResponseNotFoundException;
import com.in2it.cats.threat.console.exception.ElasticCustomException;

import co.elastic.clients.elasticsearch._types.ElasticsearchException;
import feign.FeignException;
import jakarta.validation.ConstraintViolationException;

@ControllerAdvice
public class CustomExceptionHandler {

    private static final Logger LOG = LogManager.getLogger(CustomExceptionHandler.class);
    private final MessageSource messageSource;

    @Autowired
    public CustomExceptionHandler(MessageSource messageSource) {
        this.messageSource = messageSource;
    }

    /*---------------------------------------------------
     * ELASTIC CUSTOM EXCEPTION HANDLER
     *---------------------------------------------------*/

    @ExceptionHandler(ElasticCustomException.class)
    public ResponseEntity<ResponseDTO> handleElasticCustomException(ElasticCustomException e, Locale locale) {
        LOG.error("ElasticCustomException caught: {}", e.getMessage(), e);

        String msgKey = e.getErrorMsg();
        String errorCode = e.getErrorCode();
        Object[] args = e.getArgs();
        String errorDesc = "Database error, check with support team.";

        Throwable cause = e.getCause();
        if (cause != null) {
            if (cause instanceof IndexNotFoundException) {
                msgKey = "index.not.found";
                errorCode = HttpStatus.BAD_REQUEST.toString();
            } else if (cause instanceof ElasticsearchStatusException) {
                msgKey = "incorrect.status.response";
                errorCode = HttpStatus.BAD_REQUEST.toString();
            } else if (cause instanceof ElasticsearchException) {
                msgKey = Constants.RETRIEVE_ERROR_MSG;
                errorCode = HttpStatus.INTERNAL_SERVER_ERROR.toString();
            } else if (cause instanceof IOException) {
                errorCode = HttpStatus.BAD_REQUEST.toString();
            }
        }

        return buildResponse(errorCode, messageSource.getMessage(msgKey, args, locale), errorDesc);
    }

    /*---------------------------------------------------
     * CATS CUSTOM EXCEPTION HANDLER
     *---------------------------------------------------*/

    @ExceptionHandler(CatsCustomException.class)
    public ResponseEntity<ResponseDTO> handleCatsCustomException(CatsCustomException e, Locale locale) {
        LOG.error("CatsCustomException caught: {}", e.getMessage(), e);

        String msgKey = e.getErrorMsg();
        String errorCode = e.getErrorCode();
        Object[] args = e.getArgs();
        String errorDesc = e.getCause() != null ? e.getCause().getLocalizedMessage() : "Unexpected error.";

        Throwable cause = e.getCause();
        if (cause != null) {
            if (cause instanceof ConstraintViolationException) {
                msgKey = Constants.MISSING_REQUEST_BODY_MSG;
                errorCode = HttpStatus.BAD_REQUEST.toString();
            } else if (cause instanceof DataIntegrityViolationException) {
                msgKey = Constants.MISSING_REQUEST_BODY_MSG_NOTEXIST;
                errorCode = HttpStatus.BAD_REQUEST.toString();
            } else if (cause instanceof IOException) {
                msgKey = Constants.RETRIEVE_ERROR_MSG;
                errorCode = HttpStatus.INTERNAL_SERVER_ERROR.toString();
            } else if (cause instanceof IllegalArgumentException) {
                errorCode = HttpStatus.BAD_REQUEST.toString();
            }
        }

        return buildResponse(errorCode, messageSource.getMessage(msgKey, args, locale), errorDesc);
    }

    /*---------------------------------------------------
     * GENERAL EXCEPTION HANDLER
     *---------------------------------------------------*/

    @ExceptionHandler(Exception.class)
    public ResponseEntity<ResponseDTO> handleGeneralException(Exception e, Locale locale) {
        LOG.error("Unhandled Exception caught: {}", e.getMessage(), e);

        String msgKey = getMessageKeyForGeneralException(e);
        HttpStatus status = getHttpStatusForException(e);
        String localizedMessage = e.getLocalizedMessage();

        String translatedMessage = messageSource.getMessage(msgKey, null, locale);
        return buildResponse(status.toString(), translatedMessage, localizedMessage);
    }

    /*---------------------------------------------------
     * VALIDATION ERROR HANDLER
     *---------------------------------------------------*/

    @ExceptionHandler(MethodArgumentNotValidException.class)
    public ResponseEntity<ResponseDTO> handleValidationExceptions(MethodArgumentNotValidException ex, Locale locale) {
        String firstErrorMessage = ex.getBindingResult()
                .getFieldErrors()
                .stream()
                .findFirst()
                .map(FieldError::getDefaultMessage)
                .orElse("Validation error");

        String errorDescription = messageSource.getMessage("validation.error", null, locale);
        return buildResponse(HttpStatus.BAD_REQUEST.toString(), firstErrorMessage, errorDescription);
    }

    /*---------------------------------------------------
     * HELPER METHODS
     *---------------------------------------------------*/

    private ResponseEntity<ResponseDTO> buildResponse(String errorCode, Object errorMsg, String errorDesc) {
        HttpStatus status = resolveHttpStatus(errorCode);
        ResponseDTO response = new ResponseDTO(false, null, new CustomErrorResponseDTO(errorCode, errorMsg, errorDesc));
        return ResponseEntity.status(status).body(response);
    }

    private HttpStatus resolveHttpStatus(String errorCode) {
        try {
            int code = Integer.parseInt(errorCode.split(" ")[0]);
            return HttpStatus.valueOf(code);
        } catch (Exception ex) {
            LOG.warn("Invalid HTTP status code format: {}, defaulting to 500", errorCode);
            return HttpStatus.INTERNAL_SERVER_ERROR;
        }
    }

    private String getMessageKeyForGeneralException(Exception e) {
        if (e instanceof HttpRequestMethodNotSupportedException) return "method.not.supported.msg";
        if (e instanceof HttpMessageNotReadableException) return Constants.MISSING_REQUEST_BODY_MSG;
        if (e instanceof MissingServletRequestParameterException) return "missing.request.param.msg";
        if (e instanceof FileNotFoundException) return "missing.request.file.msg";
        if (e instanceof ConstraintViolationException) return Constants.MISSING_REQUEST_BODY_MSG;
        if (e instanceof NoSuchElementException) return "core.element.error";
        if (e instanceof FeignException) return "core.connection.error";
        if (e instanceof ElasticsearchException || e instanceof ElasticsearchStatusException)
            return Constants.MISSING_REQUEST_BODY_MSG_NOTEXIST;
        if (e instanceof DataIntegrityViolationException) return Constants.MISSING_REQUEST_BODY_MSG_NOTEXIST;
        if (e instanceof ResourceAlreadyExistsException) return "already.used.data";
        if (e instanceof CatsResponseNotFoundException) return "response.not.found";
        if (e instanceof IOException) return Constants.RETRIEVE_ERROR_MSG;
        if (e instanceof ResponseException) return "iterate.response.index";
        if (e instanceof MethodArgumentNotValidException) return "invalid.pass.argument";
        return "default.error.msg";
    }

    private HttpStatus getHttpStatusForException(Exception e) {
        if (e instanceof HttpRequestMethodNotSupportedException) return HttpStatus.METHOD_NOT_ALLOWED;
        if (e instanceof HttpMessageNotReadableException
                || e instanceof MissingServletRequestParameterException
                || e instanceof FileNotFoundException
                || e instanceof ConstraintViolationException
                || e instanceof ElasticsearchException
                || e instanceof ElasticsearchStatusException
                || e instanceof DataIntegrityViolationException
                || e instanceof IllegalArgumentException
                || e instanceof MethodArgumentNotValidException) {
            return HttpStatus.BAD_REQUEST;
        }
        if (e instanceof NoSuchElementException || e instanceof CatsResponseNotFoundException)
            return HttpStatus.NOT_FOUND;
        if (e instanceof FeignException) return HttpStatus.SERVICE_UNAVAILABLE;
        if (e instanceof ResourceAlreadyExistsException) return HttpStatus.PARTIAL_CONTENT;
        return HttpStatus.INTERNAL_SERVER_ERROR;
    }
}
