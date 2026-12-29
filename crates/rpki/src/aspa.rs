use std::collections::HashMap;

/// A single ASPA record: a customer ASN and its authorized provider ASNs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AspaRecord {
    /// Customer ASN whose provider set this record describes.
    pub customer_asn: u32,
    /// Authorized provider ASNs. [`AspaTable::new`] sorts and deduplicates
    /// them. AS 0 alone means the customer has no provider; next to other
    /// ASNs it is dropped.
    pub provider_asns: Vec<u32>,
}

/// Result of checking whether one AS is an authorized provider of another.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProviderAuth {
    /// The candidate AS is in the customer's provider set.
    ProviderPlus,
    /// The customer has an ASPA but the candidate AS is not in it.
    NotProviderPlus,
    /// No ASPA record exists for the customer AS.
    NoAttestation,
}

/// Lookup table for ASPA records, keyed by customer ASN.
#[derive(Debug, Clone)]
pub struct AspaTable {
    records: HashMap<u32, Vec<u32>>,
}

impl AspaTable {
    /// Build a table from a list of ASPA records.
    ///
    /// If multiple records exist for the same customer ASN, their provider
    /// sets are merged (union). Within one cache, 8210bis replacement
    /// semantics are applied upstream in the VRP manager (one record per
    /// customer ASN per cache); the union here merges records for the same
    /// customer from *different* configured caches. AS 0 means no providers
    /// and drops out of a union with other ASNs (8210bis-32 §11).
    #[must_use]
    pub fn new(records: Vec<AspaRecord>) -> Self {
        let mut map: HashMap<u32, Vec<u32>> = HashMap::new();
        for record in records {
            let entry = map.entry(record.customer_asn).or_default();
            for asn in record.provider_asns {
                if let Err(pos) = entry.binary_search(&asn) {
                    entry.insert(pos, asn);
                }
            }
            if entry.len() > 1 && entry[0] == 0 {
                entry.remove(0);
            }
        }
        Self { records: map }
    }

    /// Return the sorted, deduplicated merged provider set for a customer.
    ///
    /// `None` means no attestation; `Some(&[])` is a present empty set.
    /// AS 0 appears only as the sole provider (an AS0 ASPA).
    #[must_use]
    pub fn providers(&self, customer: u32) -> Option<&[u32]> {
        self.records.get(&customer).map(Vec::as_slice)
    }

    /// Check whether `provider` is an authorized provider of `customer`.
    ///
    /// AS 0 in an AS0 ASPA is a listed value, so asking about provider 0
    /// returns `ProviderPlus`. AS 0 is not valid in an `AS_PATH` (RFC 7607).
    #[must_use]
    pub fn authorized(&self, customer: u32, provider: u32) -> ProviderAuth {
        match self.records.get(&customer) {
            None => ProviderAuth::NoAttestation,
            Some(providers) => {
                if providers.binary_search(&provider).is_ok() {
                    ProviderAuth::ProviderPlus
                } else {
                    ProviderAuth::NotProviderPlus
                }
            }
        }
    }

    /// Number of customer ASNs with ASPA records, including records with an
    /// empty provider set.
    #[must_use]
    pub fn len(&self) -> usize {
        self.records.len()
    }

    /// Whether the table contains no customer ASPA records.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.records.is_empty()
    }
}

impl PartialEq for AspaTable {
    fn eq(&self, other: &Self) -> bool {
        self.records == other.records
    }
}

impl Eq for AspaTable {}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn provider_lookup_preserves_presence_and_removes_mixed_as0() {
        let table = AspaTable::new(vec![
            AspaRecord {
                customer_asn: 1,
                provider_asns: vec![3, 0, 2, 3],
            },
            AspaRecord {
                customer_asn: 1,
                provider_asns: vec![4, 2],
            },
            AspaRecord {
                customer_asn: 5,
                provider_asns: vec![],
            },
        ]);
        assert_eq!(table.providers(1), Some([2, 3, 4].as_slice()));
        assert_eq!(table.providers(5), Some([].as_slice()));
        assert_eq!(table.authorized(5, 3), ProviderAuth::NotProviderPlus);
        assert_eq!(table.providers(6), None);
    }

    #[test]
    fn as0_only_survives_until_another_cache_names_a_provider() {
        let record = |asn| AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![asn],
        };
        let alone = AspaTable::new(vec![record(0), record(0)]);
        assert_eq!(alone.providers(65001), Some([0].as_slice()));
        for pair in [[0, 65002], [65002, 0]] {
            let table = AspaTable::new(pair.map(record).into());
            assert_eq!(table.providers(65001), Some([65002].as_slice()));
            assert_eq!(table.authorized(65001, 0), ProviderAuth::NotProviderPlus);
        }
    }

    #[test]
    fn empty_table_returns_no_attestation() {
        let table = AspaTable::new(vec![]);
        assert_eq!(table.authorized(65001, 65002), ProviderAuth::NoAttestation);
        assert!(table.is_empty());
    }

    #[test]
    fn provider_found() {
        let table = AspaTable::new(vec![AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65002, 65003],
        }]);
        assert_eq!(table.authorized(65001, 65002), ProviderAuth::ProviderPlus);
        assert_eq!(table.authorized(65001, 65003), ProviderAuth::ProviderPlus);
    }

    #[test]
    fn provider_not_found() {
        let table = AspaTable::new(vec![AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65002],
        }]);
        assert_eq!(
            table.authorized(65001, 65099),
            ProviderAuth::NotProviderPlus
        );
    }

    #[test]
    fn unknown_customer_returns_no_attestation() {
        let table = AspaTable::new(vec![AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65002],
        }]);
        assert_eq!(table.authorized(65099, 65002), ProviderAuth::NoAttestation);
    }

    #[test]
    fn merge_duplicate_customer_records() {
        let table = AspaTable::new(vec![
            AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002, 65003],
            },
            AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65003, 65004],
            },
        ]);
        assert_eq!(table.authorized(65001, 65002), ProviderAuth::ProviderPlus);
        assert_eq!(table.authorized(65001, 65003), ProviderAuth::ProviderPlus);
        assert_eq!(table.authorized(65001, 65004), ProviderAuth::ProviderPlus);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn unsorted_providers_are_sorted() {
        let table = AspaTable::new(vec![AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65005, 65002, 65003],
        }]);
        assert_eq!(table.authorized(65001, 65002), ProviderAuth::ProviderPlus);
        assert_eq!(table.authorized(65001, 65005), ProviderAuth::ProviderPlus);
    }

    #[test]
    fn equality() {
        let t1 = AspaTable::new(vec![AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65002],
        }]);
        let t2 = AspaTable::new(vec![AspaRecord {
            customer_asn: 65001,
            provider_asns: vec![65002],
        }]);
        assert_eq!(t1, t2);
    }

    #[test]
    fn len_and_is_empty_reflect_customer_count() {
        let empty = AspaTable::new(Vec::new());
        assert_eq!(empty.len(), 0);
        assert!(empty.is_empty());

        let table = AspaTable::new(vec![
            AspaRecord {
                customer_asn: 65001,
                provider_asns: vec![65002],
            },
            AspaRecord {
                customer_asn: 65003,
                provider_asns: vec![65004],
            },
        ]);
        assert_eq!(table.len(), 2);
        assert!(!table.is_empty());
    }
}
