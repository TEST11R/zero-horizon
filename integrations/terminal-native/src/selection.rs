//! AI work, NOT RELEASE, not independently reviewed by a human specialist.
//! Select only ordinary lanes from the complete validated mount set.
//! Opening a session loads its signing seed, even without issuing a request.

pub(super) fn select<T, S, E>(
    mounts: &[T],
    private: impl Fn(&T) -> bool,
    mut open: impl FnMut(&T) -> Result<S, E>,
    refused: E,
) -> Result<[S; 4], E> {
    let [ship, admin, commercial, vault, radio] = mounts else {
        return Err(refused);
    };
    if private(vault) || ![ship, admin, commercial, radio].into_iter().all(private) {
        return Err(refused);
    }
    Ok([open(ship)?, open(admin)?, open(commercial)?, open(radio)?])
}

#[cfg(test)]
mod tests {
    use super::select;

    #[test]
    fn vault_signer_is_never_opened() {
        let mounts = [1, 2, 3, 0, 4];
        let opened = select(
            &mounts,
            |v| *v != 0,
            |v| {
                assert_ne!(*v, 0);
                Ok(*v)
            },
            (),
        )
        .unwrap();
        assert_eq!(opened, [1, 2, 3, 4]);
    }

    #[test]
    fn reject_incomplete_crossed_or_downgraded_before_open() {
        for mounts in [&[1, 2, 3, 4][..], &[1, 2, 0, 3, 4], &[1, 2, 3, 5, 4]] {
            let result: Result<[u8; 4], ()> =
                select(mounts, |v| *v != 0, |_| panic!("unexpected signer"), ());
            assert!(result.is_err());
        }
    }

    #[test]
    fn open_failure_stops_selection() {
        let mut seen = Vec::new();
        let result = select(
            &[1, 2, 3, 0, 4],
            |v| *v != 0,
            |v| {
                seen.push(*v);
                if *v == 2 {
                    Err("stale")
                } else {
                    Ok(*v)
                }
            },
            "scope",
        );
        assert_eq!(result, Err("stale"));
        assert_eq!(seen, [1, 2]);
    }
}
