package com.in2it.cats.threat.console.dto;

import lombok.AllArgsConstructor;
import lombok.Data;
import lombok.EqualsAndHashCode;
import lombok.NoArgsConstructor;

@Data
@EqualsAndHashCode
@AllArgsConstructor
@NoArgsConstructor
public class VendorModel {

	private String vendor;
	private String model;
	private String version;

	@Override
	public boolean equals(Object o) {
		if (this == o)
			return true;
		if (!(o instanceof VendorModel))
			return false;

		VendorModel that = (VendorModel) o;

		return safeEquals(vendor, that.vendor) && safeEquals(model, that.model) && safeEquals(version, that.version);
	}

	@Override
	public int hashCode() {
		int result = vendor != null ? vendor.hashCode() : 0;
		result = 31 * result + (model != null ? model.hashCode() : 0);
		result = 31 * result + (version != null ? version.hashCode() : 0);
		return result;
	}

	private boolean safeEquals(Object a, Object b) {
		return a == b || (a != null && a.equals(b));
	}
}
