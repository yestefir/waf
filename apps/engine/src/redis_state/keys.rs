use super::*;

impl Store {
    pub async fn get(&self, key: &str) -> Result<Option<String>, Error> {
        self.get_inner(key, None).await
    }

    pub async fn get_with_context(
        &self,
        key: &str,
        context: &CallContext,
    ) -> Result<Option<String>, Error> {
        self.get_inner(key, Some(context)).await
    }

    pub(super) async fn get_inner(
        &self,
        key: &str,
        context: Option<&CallContext>,
    ) -> Result<Option<String>, Error> {
        let value: Option<Vec<u8>> = self
            .query_with_context(&redis::cmd("GET").arg(self.key(key)?), context)
            .await?;
        Ok(value.map(|value| String::from_utf8_lossy(&value).into_owned()))
    }

    pub async fn set(&self, key: &str, value: &str, ttl: Duration) -> Result<(), Error> {
        self.set_inner(key, value, ttl, None).await
    }

    pub async fn set_if_absent(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        let result: Option<String> = self
            .query_with_context(
                &redis::cmd("SET")
                    .arg(key)
                    .arg(value)
                    .arg("PX")
                    .arg(ttl)
                    .arg("NX"),
                None,
            )
            .await?;
        Ok(result.is_some())
    }

    pub async fn set_with_context(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<(), Error> {
        self.set_inner(key, value, ttl, Some(context)).await
    }

    pub(super) async fn set_inner(
        &self,
        key: &str,
        value: &str,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        self.query_with_context(
            &redis::cmd("SET").arg(key).arg(value).arg("PX").arg(ttl),
            context,
        )
        .await
    }

    pub async fn delete(&self, key: &str) -> Result<(), Error> {
        self.delete_inner(key, None).await
    }

    pub async fn delete_with_context(&self, key: &str, context: &CallContext) -> Result<(), Error> {
        self.delete_inner(key, Some(context)).await
    }

    pub(super) async fn delete_inner(
        &self,
        key: &str,
        context: Option<&CallContext>,
    ) -> Result<(), Error> {
        let _: u64 = self
            .query_with_context(&redis::cmd("DEL").arg(self.key(key)?), context)
            .await?;
        Ok(())
    }

    pub async fn increment(&self, key: &str, delta: i64, ttl: Duration) -> Result<i64, Error> {
        self.increment_inner(key, delta, ttl, None).await
    }

    pub async fn increment_with_context(
        &self,
        key: &str,
        delta: i64,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<i64, Error> {
        self.increment_inner(key, delta, ttl, Some(context)).await
    }

    pub(super) async fn increment_inner(
        &self,
        key: &str,
        delta: i64,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<i64, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        if !(0..=1_000_000).contains(&delta) {
            return Err(Error::Invalid("Redis counter delta must be 0..1000000"));
        }
        let mut call = self.state.increment.prepare_invoke();
        call.key(key).arg(delta).arg(ttl);
        self.invoke_with_context(&call, context).await
    }

    pub async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
    ) -> Result<bool, Error> {
        self.compare_and_swap_inner(key, expected, value, ttl, None)
            .await
    }

    pub async fn compare_and_swap_with_context(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
        context: &CallContext,
    ) -> Result<bool, Error> {
        self.compare_and_swap_inner(key, expected, value, ttl, Some(context))
            .await
    }

    pub(super) async fn compare_and_swap_inner(
        &self,
        key: &str,
        expected: Option<&str>,
        value: &str,
        ttl: Duration,
        context: Option<&CallContext>,
    ) -> Result<bool, Error> {
        let key = self.key(key)?;
        let ttl = ttl_ms(ttl)?;
        validate_value(value)?;
        let mut call = self.state.compare_set.prepare_invoke();
        call.key(key)
            .arg(if expected.is_some() {
                "present"
            } else {
                "missing"
            })
            .arg(expected.unwrap_or_default())
            .arg(value)
            .arg(ttl);
        self.invoke_with_context(&call, context).await
    }

    pub(super) fn key(&self, key: &str) -> Result<String, Error> {
        if key.is_empty() || key.len() > 1024 || key.contains(['\r', '\n', '\0']) {
            return Err(Error::Invalid("invalid Redis state key"));
        }
        Ok(format!("{}{key}", self.state.namespace))
    }
}
