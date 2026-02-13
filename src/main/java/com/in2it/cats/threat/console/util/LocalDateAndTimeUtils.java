package com.in2it.cats.threat.console.util;

import java.text.SimpleDateFormat;
import java.time.*;
import java.time.format.DateTimeFormatter;
import java.util.Date;
import java.util.Locale;

public class LocalDateAndTimeUtils {

    private static final DateTimeFormatter FORMAT_DD_MMM_YYYY_HH_MM = DateTimeFormatter.ofPattern("dd-MMM-yyyy HH:mm");
    private static final DateTimeFormatter FORMAT_YYYY_MMM_DD_HH_MM_SS = DateTimeFormatter.ofPattern("yyyy-MMM-dd HH:mm:ss");
    private static final DateTimeFormatter FORMAT_MMM_DD_YYYY = DateTimeFormatter.ofPattern("MMM-dd-yyyy");
    private static final DateTimeFormatter FORMAT_DD_MMM_YYYY = DateTimeFormatter.ofPattern("dd-MMM-yyyy");
    private static final DateTimeFormatter FORMAT_MMM_DD_YYYY_HH_MM_SS_SSS_UTC =
            DateTimeFormatter.ofPattern("MMM dd yyyy HH:mm:ss.SSS").withZone(ZoneId.of("UTC"));
    private static final DateTimeFormatter FORMAT_ISO_LOCAL = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.systemDefault());
    private static final DateTimeFormatter FORMAT_ISO_UTC = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'")
            .withZone(ZoneOffset.UTC);
    private static final DateTimeFormatter FORMAT_READABLE = DateTimeFormatter.ofPattern("yyyy-MM-dd, hh:mm:ss a");
    private static final DateTimeFormatter FORMAT_READABLE_FROM_ISO = DateTimeFormatter.ofPattern("yyyy-MM-dd hh:mm:ss a", Locale.ENGLISH);
    private static final DateTimeFormatter FORMATTER_ISO_ZONED = DateTimeFormatter.ISO_ZONED_DATE_TIME;
    private static final DateTimeFormatter FORMATTER_7 =  DateTimeFormatter.ofPattern("yyyy-MM-dd, hh:mm:ss a");

    private LocalDateAndTimeUtils() {
        // Prevent instantiation
    }

    // Format LocalDateTime to "dd-MMM-yyyy HH:mm"
    public static String formatTo_ddMMMYYYY_HHmm(LocalDateTime dateTime) {
        return FORMAT_DD_MMM_YYYY_HH_MM.format(dateTime);
    }

    // Format LocalDateTime to "yyyy-MMM-dd HH:mm:ss"
    public static String formatTo_yyyyMMMdd_HHmmss(LocalDateTime dateTime) {
        return FORMAT_YYYY_MMM_DD_HH_MM_SS.format(dateTime);
    }

    // Format LocalDateTime to "MMM-dd-yyyy"
    public static String formatTo_MMMddyyyy(LocalDateTime dateTime) {
        return FORMAT_MMM_DD_YYYY.format(dateTime);
    }

    // Format LocalDateTime to "dd-MMM-yyyy"
    public static String formatTo_ddMMMYYYY(LocalDateTime dateTime) {
        return FORMAT_DD_MMM_YYYY.format(dateTime);
    }

    // Convert ISO 8601 timestamp (with or without 'Z') to "MMM dd yyyy HH:mm:ss.SSS" in UTC
    public static String formatIsoTo_MMM_dd_yyyy_HH_mm_ss_SSS(String timestamp) {
        if (!timestamp.endsWith("Z")) {
            timestamp += "Z";
        }
        Instant instant = Instant.parse(timestamp);
        return FORMAT_MMM_DD_YYYY_HH_MM_SS_SSS_UTC.format(instant);
    }

    // Format epoch millis to "yyyy-MM-dd'T'HH:mm:ss.SSS'Z'" in system default zone
    public static String formatEpochToIsoLocal(long timestamp) {
        return FORMAT_ISO_LOCAL.format(Instant.ofEpochMilli(timestamp));
    }

    // Format epoch millis to "yyyy-MM-dd, hh:mm:ss a"
    public static String formatEpochToReadable(long timestamp) {
        return FORMAT_READABLE.format(LocalDateTime.ofInstant(Instant.ofEpochMilli(timestamp), ZoneId.systemDefault()));
    }

    // Convert ISO ZonedDateTime string to "yyyy-MM-dd hh:mm:ss a"
    public static String formatIsoZonedToReadable(String isoZonedDateTime) {
        ZonedDateTime zonedDateTime = ZonedDateTime.parse(isoZonedDateTime, FORMATTER_ISO_ZONED);
        return FORMAT_READABLE_FROM_ISO.format(zonedDateTime);
    }

    // Format epoch millis to ISO UTC string
    public static String formatEpochToIsoUtc(long timestamp) {
        return FORMAT_ISO_UTC.format(Instant.ofEpochMilli(timestamp));
    }

    // above added code will be used in future for proper Referencing by team

    private static final DateTimeFormatter FORMATTER_1 = DateTimeFormatter.ofPattern("dd-MMM-yyyy HH:mm");
    private static final DateTimeFormatter FORMATTER_2 = DateTimeFormatter.ofPattern("yyyy-MMM-dd HH:mm:ss");
    private static final DateTimeFormatter FORMATTER_3 = DateTimeFormatter.ofPattern("MMM-dd-yyyy");
    public static final DateTimeFormatter FORMATTER_4 = DateTimeFormatter.ofPattern("dd-MMM-yyyy");
    private static final DateTimeFormatter FORMATTER_5 = DateTimeFormatter.ofPattern("MMM dd yyyy HH:mm:ss.SSS").withZone(ZoneId.of("UTC"));
    private static final DateTimeFormatter FORMATTER_6 = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.systemDefault());
    private static final DateTimeFormatter FORMATTER_11 = DateTimeFormatter.ofPattern("yyyy-MM-dd hh:mm:ss a");
    private static final DateTimeFormatter FORMATTER_8 = DateTimeFormatter.ISO_ZONED_DATE_TIME;
    private static final DateTimeFormatter FORMATTER_9 = DateTimeFormatter.ofPattern("yyyy-MM-dd'T'HH:mm:ss.SSS'Z'").withZone(ZoneOffset.UTC);
    public static final DateTimeFormatter FORMATTER_10 = DateTimeFormatter.ofPattern("dd/MM/yyyy");
    private static final DateTimeFormatter FORMATTER_12 =DateTimeFormatter.ofPattern("yyyy/MM/dd hh:mm a", Locale.ENGLISH);
    private static final DateTimeFormatter FORMATTER_14 =DateTimeFormatter.ofPattern("dd/MM/yyyy, hh:mm a", Locale.ENGLISH);
    private static final DateTimeFormatter FORMATTER_15 =DateTimeFormatter.ofPattern("MMM d, yyyy");
    private static final DateTimeFormatter FORMATTER_16 =DateTimeFormatter.ofPattern("dd MMM yyyy | HH:mm 'hrs'", Locale.ENGLISH);



    public static String localDateAndTime_1(LocalDateTime localDateTime) {
        return FORMATTER_1.format(localDateTime);
    }

    public static String localDateAndTime_2(LocalDateTime localDateTime) {
        return FORMATTER_2.format(localDateTime);
    }

    public static String localDateAndTime_3(LocalDateTime localDateTime) {
        return FORMATTER_3.format(localDateTime);
    }

    public static String localDateAndTime_4(LocalDateTime localDateTime) {
        return FORMATTER_4.format(localDateTime);
    }

    public static String localDateAndTime_10(LocalDateTime localDateTime) {
        if (localDateTime == null) return null;
        long millis = localDateTime.atZone(ZoneId.systemDefault()).toInstant().toEpochMilli();
        return FORMATTER_10.format(Instant.ofEpochMilli(millis).atZone(ZoneId.systemDefault()).toLocalDate());

    }

    public static String localDateAndTime_11(LocalDateTime localDateTime) {
        return FORMATTER_11.format(localDateTime);
    }
    public static String localDateAndTime_5(String timestamp) {
      if (!timestamp.endsWith("Z")) {
          timestamp = timestamp + "Z"; 
      }

      Instant instant = Instant.parse(timestamp);
      LocalDateTime dateTime = LocalDateTime.ofInstant(instant, ZoneId.of("UTC"));
      return FORMATTER_5.format(dateTime);
    }
    
    public static String localDateAndTime_6(long timestamp) {
    	Instant instant = Instant.ofEpochMilli(timestamp);
    	return FORMATTER_6.format(instant);
    }
    
    public static String localDateAndTime_7(long timestamp) {
        return Instant.ofEpochMilli(timestamp)
                .atZone(ZoneId.of("UTC"))
                .format(FORMATTER_7);
    }
    
    public static String localDateAndTime_8(String timeFomatISO8601) {
    	
		ZonedDateTime zonedDateTime = ZonedDateTime.parse(timeFomatISO8601, FORMATTER_8);
		DateTimeFormatter outputFormatter = DateTimeFormatter.ofPattern("yyyy-MM-dd hh:mm:ss a", Locale.ENGLISH);
		return zonedDateTime.format(outputFormatter);
		
    }

    public static String localDateAndTime_9(long timestamp) {
        Instant instant = Instant.ofEpochMilli(timestamp);
        return FORMATTER_9.format(instant);
    }
    
    public static LocalDateTime parseToLocalDateTime_12(String input) {
        return LocalDateTime.parse(input, FORMATTER_12);
    }
    
    public static String localDateAndTime_14(long timestamp) {
	    return Instant.ofEpochMilli(timestamp)
	            .atZone(ZoneId.of("UTC"))
	            .format(FORMATTER_14);
	}
    public static String localDateAndTime_13(Long timestamp) {
    	 return Instant.ofEpochMilli(timestamp)
                 .atZone(ZoneId.of("UTC"))
                 .format(FORMAT_READABLE_FROM_ISO);
    }
    public static String localDateAndTime_16(String isoTimestamp) {
        return Instant.parse(isoTimestamp)
                .atZone(ZoneId.of("UTC"))
                .format(FORMATTER_16);
    }

    public static String localDateAndTime_15(String input) {
        OffsetDateTime date = OffsetDateTime.parse(input+"z");
        return date.format(FORMATTER_15);
    }


}
