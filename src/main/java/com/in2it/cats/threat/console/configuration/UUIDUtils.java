package com.in2it.cats.threat.console.configuration;

import java.util.UUID;

public class UUIDUtils {
    public static  String generateId(){
        return UUID.randomUUID().toString();
    }
}
