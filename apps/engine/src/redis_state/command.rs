use super::*;

impl Store {
    pub(super) async fn query<T: FromRedisValue>(&self, cmd: &Cmd) -> Result<T, Error> {
        self.query_with_context(cmd, None).await
    }

    pub(super) async fn query_with_context<T: FromRedisValue>(
        &self,
        cmd: &Cmd,
        context: Option<&CallContext>,
    ) -> Result<T, Error> {
        let deadline = self
            .state
            .deadline
            .map(|deadline| tokio::time::Instant::now() + deadline);
        for attempt in 0..=self.state.max_retries {
            let lease = match self.acquire(deadline, false, context).await {
                Ok(lease) => lease,
                Err(error)
                    if attempt < self.state.max_retries && redis_error_should_retry(&error) =>
                {
                    self.wait_retry(deadline, attempt, context).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut connection = clone_connection(&lease.slot);
            let response = match deadline {
                Some(deadline) => {
                    tokio::time::timeout_at(deadline, cmd.query_async(&mut connection)).await
                }
                None => Ok(cmd.query_async(&mut connection).await),
            };
            match response {
                Ok(Ok(value)) => {
                    drop(connection);
                    self.mark_connected(&lease.slot);
                    drop(lease);
                    self.warm_min_idle().await;
                    return Ok(value);
                }
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    drop(lease);
                    self.wait_retry(deadline, attempt, context).await?;
                }
                Ok(Err(error)) => {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    return Err(error.into());
                }
                Err(_) => {
                    drop(connection);
                    self.mark_disconnected(&lease.slot);
                    return Err(Error::Timeout);
                }
            }
        }
        Err(Error::Timeout)
    }

    pub(super) async fn invoke<T: FromRedisValue>(
        &self,
        call: &ScriptInvocation<'_>,
    ) -> Result<T, Error> {
        self.invoke_with_context(call, None).await
    }

    pub(super) async fn invoke_with_context<T: FromRedisValue>(
        &self,
        call: &ScriptInvocation<'_>,
        context: Option<&CallContext>,
    ) -> Result<T, Error> {
        let deadline = self
            .state
            .deadline
            .map(|deadline| tokio::time::Instant::now() + deadline);
        for attempt in 0..=self.state.max_retries {
            let lease = match self.acquire(deadline, false, context).await {
                Ok(lease) => lease,
                Err(error)
                    if attempt < self.state.max_retries && redis_error_should_retry(&error) =>
                {
                    self.wait_retry(deadline, attempt, context).await?;
                    continue;
                }
                Err(error) => return Err(error),
            };
            let mut connection = clone_connection(&lease.slot);
            let response = match deadline {
                Some(deadline) => {
                    tokio::time::timeout_at(deadline, call.invoke_async(&mut connection)).await
                }
                None => Ok(call.invoke_async(&mut connection).await),
            };
            match response {
                Ok(Ok(value)) => {
                    drop(connection);
                    self.mark_connected(&lease.slot);
                    drop(lease);
                    self.warm_min_idle().await;
                    return Ok(value);
                }
                Ok(Err(error))
                    if attempt < self.state.max_retries && redis_command_should_retry(&error) =>
                {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    drop(lease);
                    self.wait_retry(deadline, attempt, context).await?;
                }
                Ok(Err(error)) => {
                    let disconnected = error.is_io_error();
                    drop(connection);
                    if disconnected {
                        self.mark_disconnected(&lease.slot);
                    } else {
                        self.mark_connected(&lease.slot);
                    }
                    return Err(error.into());
                }
                Err(_) => {
                    drop(connection);
                    self.mark_disconnected(&lease.slot);
                    return Err(Error::Timeout);
                }
            }
        }
        Err(Error::Timeout)
    }
}
