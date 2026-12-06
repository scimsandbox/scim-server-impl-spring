package de.palsoftware.scim.server.impl.service;

import tools.jackson.core.JacksonException;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import de.palsoftware.scim.server.impl.entity.ScimAsyncEvent;
import de.palsoftware.scim.server.impl.model.Workspace;
import de.palsoftware.scim.server.impl.repository.ScimAsyncEventRepository;
import de.palsoftware.scim.server.impl.repository.WorkspaceRepository;
import de.palsoftware.scim.server.impl.scim.error.ScimException;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.Mockito;
import org.springframework.core.task.SyncTaskExecutor;

import java.time.Duration;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class ScimAsyncEventServiceTest {

    private ScimAsyncEventRepository asyncEventRepository;
    private WorkspaceRepository workspaceRepository;
    private ObjectMapper objectMapper;
    private ScimAsyncEventService service;

    private final UUID workspaceId = UUID.randomUUID();
    private Workspace mockWorkspace;

    @BeforeEach
    void setUp() {
        asyncEventRepository = Mockito.mock(ScimAsyncEventRepository.class);
        workspaceRepository = Mockito.mock(WorkspaceRepository.class);
        objectMapper = JsonMapper.builder().build();

        mockWorkspace = new Workspace();
        mockWorkspace.setId(workspaceId);
        mockWorkspace.setName("Test Workspace");

        when(workspaceRepository.getReferenceById(workspaceId)).thenReturn(mockWorkspace);

        // Use SyncTaskExecutor for deterministic unit testing
        service = new ScimAsyncEventService(
                asyncEventRepository,
                workspaceRepository,
                objectMapper,
                new SyncTaskExecutor(),
                org.springframework.transaction.support.TransactionOperations.withoutTransaction()
        );
    }

    private void stubSavedEventTransitions(ScimAsyncEvent savedEvent) {
        when(asyncEventRepository.saveAndFlush(any(ScimAsyncEvent.class))).thenAnswer(invocation -> {
            ScimAsyncEvent event = invocation.getArgument(0);
            savedEvent.setTxnId(event.getTxnId());
            savedEvent.setStatus(event.getStatus());
            savedEvent.setOperation(event.getOperation());
            return event;
        });
        when(asyncEventRepository.findById(any(UUID.class))).thenReturn(Optional.of(savedEvent));
        when(asyncEventRepository.transitionPendingToCompleted(any(UUID.class), any(), any(Instant.class), any(String.class)))
                .thenAnswer(inv -> {
                    if ("PENDING".equals(savedEvent.getStatus())) {
                        savedEvent.setStatus("COMPLETED");
                        UUID resId = inv.getArgument(1);
                        if (resId != null) {
                            savedEvent.setResourceId(resId);
                        }
                        savedEvent.setCompletedAt(inv.getArgument(2));
                        savedEvent.setSetPayload(inv.getArgument(3));
                        return 1;
                    }
                    return 0;
                });
        when(asyncEventRepository.transitionPendingToFailed(any(UUID.class), any(Instant.class), any(String.class)))
                .thenAnswer(inv -> {
                    if ("PENDING".equals(savedEvent.getStatus())) {
                        savedEvent.setStatus("FAILED");
                        savedEvent.setCompletedAt(inv.getArgument(1));
                        savedEvent.setSetPayload(inv.getArgument(2));
                        return 1;
                    }
                    return 0;
                });
    }

    @Test
    @SuppressWarnings("unchecked")
    void testSubmitAsync_Success() throws Exception {
        UUID newUserId = UUID.randomUUID();
        String baseUrl = "http://localhost:8080/ws/" + workspaceId + "/scim/v2";

        ScimAsyncEvent savedEvent = new ScimAsyncEvent();
        savedEvent.setWorkspace(mockWorkspace);
        savedEvent.setCreatedAt(Instant.now());

        stubSavedEventTransitions(savedEvent);

        UUID txnId = service.submitAsync(
                workspaceId,
                "POST",
                "User",
                null,
                baseUrl,
                () -> Map.of("id", newUserId.toString(), "userName", "async.user", "password", "secret")
        );

        assertNotNull(txnId);
        verify(asyncEventRepository).saveAndFlush(any(ScimAsyncEvent.class));
        verify(asyncEventRepository).transitionPendingToCompleted(eq(txnId), eq(newUserId), any(Instant.class), any(String.class));

        assertEquals("COMPLETED", savedEvent.getStatus());
        assertEquals("POST", savedEvent.getOperation());
        assertNotNull(savedEvent.getCompletedAt());
        assertEquals(newUserId, savedEvent.getResourceId());
        assertNotNull(savedEvent.getSetPayload());

        Map<String, Object> set = objectMapper.readValue(savedEvent.getSetPayload(), new TypeReference<Map<String, Object>>() {});
        assertEquals(baseUrl, set.get("iss"));
        assertEquals(txnId.toString(), set.get("txn"));
        assertNotNull(set.get("jti"));
        assertNotNull(set.get("iat"));

        Map<String, Object> subId = (Map<String, Object>) set.get("sub_id");
        assertEquals("uri", subId.get("format"));
        assertEquals(baseUrl + "/Users/" + newUserId, subId.get("uri"));

        Map<String, Object> events = (Map<String, Object>) set.get("events");
        // Updated per RFC 9967 §2.5.1.3 & §2.4.1: carries misc:asyncresp + prov:create:full with "data" wrapper
        assertTrue(events.containsKey(ScimAsyncEventService.ASYNC_RESP_EVENT_URI));
        Map<String, Object> asyncResp = (Map<String, Object>) events.get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
        assertEquals("201", asyncResp.get("status"));
        assertEquals("POST", asyncResp.get("method"));
        assertEquals(baseUrl + "/Users/" + newUserId, asyncResp.get("location"));

        assertTrue(events.containsKey("urn:ietf:params:scim:event:prov:create:full"));
        Map<String, Object> createPayload = (Map<String, Object>) events.get("urn:ietf:params:scim:event:prov:create:full");
        Map<String, Object> data = (Map<String, Object>) createPayload.get("data");
        assertNotNull(data);
        assertEquals(newUserId.toString(), data.get("id"));
        assertFalse(data.containsKey("password"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void testSubmitAsync_FailureStoresErrorSet() throws Exception {
        String baseUrl = "http://localhost:8080/ws/" + workspaceId + "/scim/v2";
        ScimAsyncEvent savedEvent = new ScimAsyncEvent();
        savedEvent.setWorkspace(mockWorkspace);
        savedEvent.setCreatedAt(Instant.now());

        stubSavedEventTransitions(savedEvent);

        UUID txnId = service.submitAsync(
                workspaceId,
                "POST",
                "User",
                null,
                baseUrl,
                () -> { throw new ScimException(409, "uniqueness", "Duplicate userName"); }
        );

        assertNotNull(txnId);
        assertEquals("FAILED", savedEvent.getStatus());
        assertEquals("POST", savedEvent.getOperation());
        assertNotNull(savedEvent.getCompletedAt());
        assertNotNull(savedEvent.getSetPayload());

        Map<String, Object> set = objectMapper.readValue(savedEvent.getSetPayload(), new TypeReference<>() {});
        assertEquals(txnId.toString(), set.get("txn"));
        Map<String, Object> events = (Map<String, Object>) set.get("events");
        Map<String, Object> asyncResp = (Map<String, Object>) events.get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
        assertEquals("409", asyncResp.get("status"));
        assertEquals("POST", asyncResp.get("method"));
        Map<String, Object> resp = (Map<String, Object>) asyncResp.get("response");
        assertEquals("409", resp.get("status"));
        assertEquals("uniqueness", resp.get("scimType"));
        assertTrue(resp.get("detail").toString().contains("Duplicate userName"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void testBuildSetPayload_DeleteAndPatchNotice() throws Exception {
        UUID resId = UUID.randomUUID();
        UUID txnId = UUID.randomUUID();
        String baseUrl = "http://localhost:8080/ws/" + workspaceId + "/scim/v2";

        // Updated per RFC 9967 §2.4.4: delete event MUST NOT carry :full or :notice suffix
        String deleteJson = service.buildSetPayload(baseUrl, txnId, "DELETE", "Group", resId, Map.of("id", resId.toString()));
        Map<String, Object> deleteSet = objectMapper.readValue(deleteJson, new TypeReference<>() {});
        Map<String, Object> delAsyncResp = (Map<String, Object>) ((Map<String, Object>) deleteSet.get("events")).get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
        assertEquals("204", delAsyncResp.get("status"));
        assertEquals("DELETE", delAsyncResp.get("method"));
        Map<String, Object> delEvents = (Map<String, Object>) deleteSet.get("events");
        assertTrue(delEvents.containsKey("urn:ietf:params:scim:event:prov:delete"));
        assertFalse(delEvents.containsKey("urn:ietf:params:scim:event:prov:delete:full"));

        // RFC 9967 §2.2 / §2.4.3: patch:notice emits modified attribute paths
        String patchJson = service.buildSetPayload(
                baseUrl, txnId, "PATCH", "User", resId,
                Map.of("id", resId.toString(), "displayName", "Alice"),
                List.of("displayName", "emails.value"));
        Map<String, Object> patchSet = objectMapper.readValue(patchJson, new TypeReference<>() {});
        Map<String, Object> patchAsyncResp = (Map<String, Object>) ((Map<String, Object>) patchSet.get("events")).get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
        assertEquals("200", patchAsyncResp.get("status"));
        assertEquals("PATCH", patchAsyncResp.get("method"));
        Map<String, Object> patchEvents = (Map<String, Object>) patchSet.get("events");
        Map<String, Object> notice = (Map<String, Object>) patchEvents.get("urn:ietf:params:scim:event:prov:patch:notice");
        assertNotNull(notice);
        assertEquals(List.of("displayName", "emails.value"), notice.get("attributes"));
        assertFalse(notice.containsKey("data"));

        // PUT maps to prov:put:full and status 200
        String putJson = service.buildSetPayload(
                baseUrl, txnId, "PUT", "User", resId,
                Map.of("id", resId.toString(), "displayName", "Alice Put"));
        Map<String, Object> putSet = objectMapper.readValue(putJson, new TypeReference<>() {});
        Map<String, Object> putAsyncResp = (Map<String, Object>) ((Map<String, Object>) putSet.get("events")).get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
        assertEquals("200", putAsyncResp.get("status"));
        assertEquals("PUT", putAsyncResp.get("method"));
        Map<String, Object> putEvents = (Map<String, Object>) putSet.get("events");
        assertTrue(putEvents.containsKey("urn:ietf:params:scim:event:prov:put:full"));
    }

    @Test
    void testGetEventAndAwaitNoOpWhenNotInFlight() {
        UUID txnId = UUID.randomUUID();
        ScimAsyncEvent event = new ScimAsyncEvent();
        event.setTxnId(txnId);
        when(asyncEventRepository.findByTxnIdAndWorkspaceId(eq(txnId), eq(workspaceId))).thenReturn(Optional.of(event));

        service.awaitIfInFlight(txnId, Duration.ofMillis(50));
        Optional<ScimAsyncEvent> result = service.getEvent(txnId, workspaceId);
        assertTrue(result.isPresent());
        assertEquals(txnId, result.get().getTxnId());
    }

    @Test
    @SuppressWarnings("unchecked")
    void testAutowiredConstructorPresentAndResolvesObjectProvider() throws NoSuchMethodException {
        var ctor = ScimAsyncEventService.class.getConstructor(
                ScimAsyncEventRepository.class,
                WorkspaceRepository.class,
                ObjectMapper.class,
                org.springframework.beans.factory.ObjectProvider.class,
                org.springframework.transaction.PlatformTransactionManager.class
        );
        assertTrue(ctor.isAnnotationPresent(org.springframework.beans.factory.annotation.Autowired.class));

        org.springframework.beans.factory.ObjectProvider<org.springframework.core.task.TaskExecutor> provider =
                Mockito.mock(org.springframework.beans.factory.ObjectProvider.class);
        when(provider.getIfAvailable(any())).thenReturn(new SyncTaskExecutor());
        org.springframework.transaction.PlatformTransactionManager ptm =
                Mockito.mock(org.springframework.transaction.PlatformTransactionManager.class);

        ScimAsyncEventService autowiredService = new ScimAsyncEventService(
                asyncEventRepository,
                workspaceRepository,
                objectMapper,
                provider,
                ptm
        );
        assertNotNull(autowiredService);
        verify(provider).getIfAvailable(any());
    }

    @Test
    void testSubmitAsync_ExecutorRejection_MarksFlushedPendingEventFailedAndRethrows() {
        org.springframework.core.task.TaskRejectedException rejection =
                new org.springframework.core.task.TaskRejectedException("Queue full");
        ScimAsyncEventService rejectingService = new ScimAsyncEventService(
                asyncEventRepository,
                workspaceRepository,
                objectMapper,
                task -> {
                    throw rejection;
                },
                org.springframework.transaction.support.TransactionOperations.withoutTransaction()
        );

        ScimAsyncEvent savedEvent = new ScimAsyncEvent();
        savedEvent.setWorkspace(mockWorkspace);
        savedEvent.setCreatedAt(Instant.now());

        stubSavedEventTransitions(savedEvent);

        org.springframework.core.task.TaskRejectedException thrown = assertThrows(
                org.springframework.core.task.TaskRejectedException.class,
                () -> rejectingService.submitAsync(
                        workspaceId,
                        "create",
                        "User",
                        null,
                        "http://localhost:8080/ws/" + workspaceId + "/scim/v2",
                        () -> Map.of("userName", "never-runs")));

        assertSame(rejection, thrown);
        assertEquals("FAILED", savedEvent.getStatus());
        assertNotNull(savedEvent.getSetPayload());
        verify(asyncEventRepository).transitionPendingToFailed(eq(savedEvent.getTxnId()), any(Instant.class), any(String.class));
    }

    @Test
    void testSubmitAsync_WorkerThrowsError_MarksEventFailedBeforeRethrowingError() {
        ScimAsyncEvent savedEvent = new ScimAsyncEvent();
        savedEvent.setWorkspace(mockWorkspace);
        savedEvent.setCreatedAt(Instant.now());

        stubSavedEventTransitions(savedEvent);

        AssertionError boom = new AssertionError("worker assertion failure");
        AssertionError thrown = assertThrows(
                AssertionError.class,
                () -> service.submitAsync(
                        workspaceId,
                        "create",
                        "User",
                        null,
                        "http://localhost:8080/ws/" + workspaceId + "/scim/v2",
                        () -> {
                            throw boom;
                        }));

        assertSame(boom, thrown);
        assertEquals("FAILED", savedEvent.getStatus());
        assertNotNull(savedEvent.getSetPayload());
        // Marked FAILED exactly once (not duplicated by outer catch)
        verify(asyncEventRepository, times(1)).transitionPendingToFailed(eq(savedEvent.getTxnId()), any(Instant.class), any(String.class));
    }

    @Test
    void testCanonicalizeOperation_Valid() {
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("POST"));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("post"));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("create"));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("CREATE"));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("  create  "));
        assertEquals("PUT", ScimAsyncEventService.canonicalizeOperation("PUT"));
        assertEquals("PUT", ScimAsyncEventService.canonicalizeOperation("put"));
        assertEquals("PUT", ScimAsyncEventService.canonicalizeOperation("  put  "));
        assertEquals("PATCH", ScimAsyncEventService.canonicalizeOperation("PATCH"));
        assertEquals("PATCH", ScimAsyncEventService.canonicalizeOperation("patch"));
        assertEquals("DELETE", ScimAsyncEventService.canonicalizeOperation("DELETE"));
        assertEquals("DELETE", ScimAsyncEventService.canonicalizeOperation("delete"));
    }

    @Test
    void testCanonicalizeOperation_CaseVariationsAndWhitespaceStress() {
        // Mixed-case and whitespace variations
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("cReAtE"));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("PoSt"));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation("   cReAtE \t\n  "));
        assertEquals("POST", ScimAsyncEventService.canonicalizeOperation(" \t PoSt \r\n "));
        assertEquals("PUT", ScimAsyncEventService.canonicalizeOperation("pUt"));
        assertEquals("PUT", ScimAsyncEventService.canonicalizeOperation("   \t pUt \n  "));
        assertEquals("PATCH", ScimAsyncEventService.canonicalizeOperation("pAtCh"));
        assertEquals("PATCH", ScimAsyncEventService.canonicalizeOperation(" \r\n  pAtCh \t "));
        assertEquals("DELETE", ScimAsyncEventService.canonicalizeOperation("dElEtE"));
        assertEquals("DELETE", ScimAsyncEventService.canonicalizeOperation("   \n dElEtE \t\r "));
    }

    @Test
    void testCanonicalizeOperation_InvalidThrows() {
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation(null));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation(""));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("   "));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation(" \t \n \r "));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("GET"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("HEAD"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("OPTIONS"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("CONNECT"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("TRACE"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("   OPTIONS   "));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("POSTING"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("PATCHWORK"));
        assertThrows(IllegalArgumentException.class, () -> ScimAsyncEventService.canonicalizeOperation("1234"));
    }

    @Test
    @SuppressWarnings("unchecked")
    void testBuildSetPayload_MiscAsyncRespAlwaysIncludesMethodMatchingCanonicalOperation() throws Exception {
        UUID resId = UUID.randomUUID();
        UUID txnId = UUID.randomUUID();
        String baseUrl = "http://localhost:8080/ws/" + workspaceId + "/scim/v2";

        Map<String, String> opExpectedMethod = Map.of(
                "POST", "POST",
                "create", "POST",
                "cReAtE", "POST",
                "  PoSt  ", "POST",
                "PUT", "PUT",
                "pUt", "PUT",
                "PATCH", "PATCH",
                "pAtCh", "PATCH",
                "DELETE", "DELETE",
                "dElEtE", "DELETE"
        );

        for (Map.Entry<String, String> entry : opExpectedMethod.entrySet()) {
            String rawOp = entry.getKey();
            String expectedMethod = entry.getValue();

            String json = service.buildSetPayload(baseUrl, txnId, rawOp, "User", resId, Map.of("id", resId.toString()));
            Map<String, Object> set = objectMapper.readValue(json, new TypeReference<>() {});
            Map<String, Object> events = (Map<String, Object>) set.get("events");
            assertNotNull(events, "Events object must be present for op: " + rawOp);

            Map<String, Object> asyncResp = (Map<String, Object>) events.get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
            assertNotNull(asyncResp, "misc:asyncresp must be present for op: " + rawOp);
            assertEquals(expectedMethod, asyncResp.get("method"), "misc:asyncresp.method must match canonical op");

            if ("POST".equals(expectedMethod)) {
                assertEquals("201", asyncResp.get("status"), "POST must map to HTTP 201");
                assertTrue(events.containsKey("urn:ietf:params:scim:event:prov:create:full"),
                        "POST must contain urn:ietf:params:scim:event:prov:create:full");
            } else if ("DELETE".equals(expectedMethod)) {
                assertEquals("204", asyncResp.get("status"), "DELETE must map to HTTP 204");
                assertTrue(events.containsKey("urn:ietf:params:scim:event:prov:delete"),
                        "DELETE must contain urn:ietf:params:scim:event:prov:delete");
            } else if ("PUT".equals(expectedMethod)) {
                assertEquals("200", asyncResp.get("status"), "PUT must map to HTTP 200");
                assertTrue(events.containsKey("urn:ietf:params:scim:event:prov:put:full"),
                        "PUT must contain urn:ietf:params:scim:event:prov:put:full");
            } else if ("PATCH".equals(expectedMethod)) {
                assertEquals("200", asyncResp.get("status"), "PATCH must map to HTTP 200");
                assertTrue(events.containsKey("urn:ietf:params:scim:event:prov:patch:full") || events.containsKey("urn:ietf:params:scim:event:prov:patch:notice"),
                        "PATCH must contain patch:full or patch:notice");
            }
        }
    }

    @Test
    @SuppressWarnings("unchecked")
    void testBuildErrorSetPayloadSafe_IncludesMethodMatchingCanonicalOperation() throws Exception {
        UUID resId = UUID.randomUUID();
        UUID txnId = UUID.randomUUID();
        String baseUrl = "http://localhost:8080/ws/" + workspaceId + "/scim/v2";

        Map<String, String> opExpectedMethod = Map.of(
                "POST", "POST",
                "create", "POST",
                "cReAtE", "POST",
                "PUT", "PUT",
                "pUt", "PUT",
                "PATCH", "PATCH",
                "DELETE", "DELETE"
        );

        for (Map.Entry<String, String> entry : opExpectedMethod.entrySet()) {
            String rawOp = entry.getKey();
            String expectedMethod = entry.getValue();

            String json = service.buildErrorSetPayloadSafe(baseUrl, txnId, "User", resId, rawOp,
                    new ScimException(400, "invalidValue", "Bad input"));
            Map<String, Object> set = objectMapper.readValue(json, new TypeReference<>() {});
            Map<String, Object> events = (Map<String, Object>) set.get("events");
            assertNotNull(events);

            Map<String, Object> asyncResp = (Map<String, Object>) events.get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
            assertNotNull(asyncResp);
            assertEquals("400", asyncResp.get("status"));
            assertEquals(expectedMethod, asyncResp.get("method"));

            Map<String, Object> resp = (Map<String, Object>) asyncResp.get("response");
            assertNotNull(resp);
            assertEquals("400", resp.get("status"));
            assertEquals("invalidValue", resp.get("scimType"));
        }
    }

    @Test
    void testSubmitAsync_LegacyCreate_CanonicalizedToPost() {
        String baseUrl = "http://localhost:8080/ws/" + workspaceId + "/scim/v2";
        ScimAsyncEvent savedEvent = new ScimAsyncEvent();
        savedEvent.setWorkspace(mockWorkspace);
        savedEvent.setCreatedAt(Instant.now());

        when(asyncEventRepository.saveAndFlush(any(ScimAsyncEvent.class))).thenAnswer(invocation -> {
            ScimAsyncEvent event = invocation.getArgument(0);
            savedEvent.setTxnId(event.getTxnId());
            savedEvent.setStatus(event.getStatus());
            savedEvent.setOperation(event.getOperation());
            return event;
        });
        when(asyncEventRepository.findById(any(UUID.class))).thenReturn(Optional.of(savedEvent));

        service.submitAsync(
                workspaceId,
                "create",
                "User",
                null,
                baseUrl,
                () -> Map.of("userName", "legacy.create")
        );

        assertEquals("POST", savedEvent.getOperation());
    }

    @Test
    void testUpdateEventCompletedAndFailed_DoNotOverwriteAlreadyTerminalEvents() {
        UUID txnId = UUID.randomUUID();
        ScimAsyncEvent reapedEvent = new ScimAsyncEvent();
        reapedEvent.setTxnId(txnId);
        reapedEvent.setStatus("FAILED");
        reapedEvent.setSetPayload("{\"reaped\":true}");

        when(asyncEventRepository.transitionPendingToCompleted(eq(txnId), any(), any(), any())).thenReturn(0);
        when(asyncEventRepository.transitionPendingToFailed(eq(txnId), any(), any())).thenReturn(0);
        when(asyncEventRepository.findById(txnId)).thenReturn(Optional.of(reapedEvent));

        service.updateEventCompleted(txnId, UUID.randomUUID(), "{\"completed\":true}");
        assertEquals("FAILED", reapedEvent.getStatus());
        assertEquals("{\"reaped\":true}", reapedEvent.getSetPayload());
        verify(asyncEventRepository, never()).save(any());

        ScimAsyncEvent completedEvent = new ScimAsyncEvent();
        completedEvent.setTxnId(txnId);
        completedEvent.setStatus("COMPLETED");
        completedEvent.setSetPayload("{\"completed\":true}");
        when(asyncEventRepository.findById(txnId)).thenReturn(Optional.of(completedEvent));

        service.updateEventFailedWithPayload(txnId, "{\"failed\":true}");
        assertEquals("COMPLETED", completedEvent.getStatus());
        assertEquals("{\"completed\":true}", completedEvent.getSetPayload());
        verify(asyncEventRepository, never()).save(any());
    }

    @Test
    @SuppressWarnings("unchecked")
    void testWorkerTransactionRollsBackWhenEventWasAlreadyReaped() {
        org.springframework.transaction.TransactionStatus txStatus =
                Mockito.mock(org.springframework.transaction.TransactionStatus.class);
        org.springframework.transaction.support.TransactionOperations txOps =
                new org.springframework.transaction.support.TransactionOperations() {
                    @Override
                    public <T> T execute(org.springframework.transaction.support.TransactionCallback<T> action) {
                        return action.doInTransaction(txStatus);
                    }

                    @Override
                    public void executeWithoutResult(java.util.function.Consumer<org.springframework.transaction.TransactionStatus> action) {
                        action.accept(txStatus);
                    }
                };

        ScimAsyncEventService txService = new ScimAsyncEventService(
                asyncEventRepository,
                workspaceRepository,
                objectMapper,
                new SyncTaskExecutor(),
                txOps
        );

        when(asyncEventRepository.saveAndFlush(any(ScimAsyncEvent.class))).thenAnswer(inv -> inv.getArgument(0));
        // Simulate event already marked FAILED by reaper before worker finishes -> returns 0 rows updated
        when(asyncEventRepository.transitionPendingToCompleted(any(UUID.class), any(), any(Instant.class), any(String.class)))
                .thenReturn(0);

        UUID txnId = txService.submitAsync(
                workspaceId,
                "POST",
                "User",
                null,
                "http://localhost:8080/ws/" + workspaceId + "/scim/v2",
                () -> Map.of("id", UUID.randomUUID().toString(), "userName", "reaped.user")
        );

        assertNotNull(txnId);
        verify(txStatus).setRollbackOnly();

        // Also verify @Autowired 5-arg constructor with PlatformTransactionManager
        org.springframework.beans.factory.ObjectProvider<org.springframework.core.task.TaskExecutor> provider =
                Mockito.mock(org.springframework.beans.factory.ObjectProvider.class);
        when(provider.getIfAvailable(any())).thenReturn(new SyncTaskExecutor());
        org.springframework.transaction.PlatformTransactionManager ptm =
                Mockito.mock(org.springframework.transaction.PlatformTransactionManager.class);
        when(ptm.getTransaction(any())).thenReturn(txStatus);

        ScimAsyncEventService ptmService = new ScimAsyncEventService(
                asyncEventRepository,
                workspaceRepository,
                objectMapper,
                provider,
                ptm
        );
        ptmService.submitAsync(
                workspaceId,
                "POST",
                "User",
                null,
                "http://localhost:8080/ws/" + workspaceId + "/scim/v2",
                () -> Map.of("id", UUID.randomUUID().toString(), "userName", "reaped.user2")
        );
        verify(txStatus, times(2)).setRollbackOnly();

        // Verify null PlatformTransactionManager or TransactionOperations is rejected
        assertThrows(NullPointerException.class, () -> new ScimAsyncEventService(
                asyncEventRepository, workspaceRepository, objectMapper, provider, (org.springframework.transaction.PlatformTransactionManager) null));
        assertThrows(NullPointerException.class, () -> new ScimAsyncEventService(
                asyncEventRepository, workspaceRepository, objectMapper, new SyncTaskExecutor(), (org.springframework.transaction.support.TransactionOperations) null));
    }

    @Test
    void testScimAsyncEventCreatedAtColumnIsNotUpdatable() throws NoSuchFieldException {
        jakarta.persistence.Column col = ScimAsyncEvent.class
                .getDeclaredField("createdAt")
                .getAnnotation(jakarta.persistence.Column.class);
        assertNotNull(col);
        assertFalse(col.updatable(), "created_at must remain updatable = false");
    }

    @Test
    @SuppressWarnings("unchecked")
    void testSubmitAsync_JacksonExceptionBuildingSetPayload_WrapsInIllegalStateAndMarksFailed() {
        ObjectMapper realMapper = JsonMapper.builder().build();

        java.util.concurrent.atomic.AtomicReference<Throwable> thrownInTx = new java.util.concurrent.atomic.AtomicReference<>();
        org.springframework.transaction.support.TransactionOperations capturingTxOps =
                new org.springframework.transaction.support.TransactionOperations() {
                    @Override
                    public <T> T execute(org.springframework.transaction.support.TransactionCallback<T> action) {
                        try {
                            return action.doInTransaction(new org.springframework.transaction.support.SimpleTransactionStatus());
                        } catch (Throwable t) {
                            thrownInTx.set(t);
                            throw t;
                        }
                    }

                    @Override
                    public void executeWithoutResult(java.util.function.Consumer<org.springframework.transaction.TransactionStatus> action) {
                        try {
                            action.accept(new org.springframework.transaction.support.SimpleTransactionStatus());
                        } catch (Throwable t) {
                            thrownInTx.set(t);
                            throw t;
                        }
                    }
                };

        ScimAsyncEventService failingService = new ScimAsyncEventService(
                asyncEventRepository,
                workspaceRepository,
                realMapper,
                new SyncTaskExecutor(),
                capturingTxOps
        );

        ScimAsyncEvent savedEvent = new ScimAsyncEvent();
        savedEvent.setWorkspace(mockWorkspace);
        savedEvent.setCreatedAt(Instant.now());
        stubSavedEventTransitions(savedEvent);

        // Nested map with a null key triggers a clean DatabindException (JacksonException) in
        // buildSetPayload, while the fallback error SET payload (which omits the resource) serializes cleanly.
        Map<Object, Object> badMap = new java.util.LinkedHashMap<>();
        badMap.put(null, "v");
        Map<String, Object> unserializableResource = new java.util.LinkedHashMap<>();
        unserializableResource.put("id", UUID.randomUUID().toString());
        unserializableResource.put("userName", "jackson.fail");
        unserializableResource.put("bad", badMap);

        UUID txnId = failingService.submitAsync(
                workspaceId,
                "POST",
                "User",
                null,
                "http://localhost:8080/ws/" + workspaceId + "/scim/v2",
                () -> unserializableResource
        );

        assertNotNull(txnId);
        assertInstanceOf(IllegalStateException.class, thrownInTx.get());
        assertEquals("Failed to build async SET payload", thrownInTx.get().getMessage());
        assertInstanceOf(JacksonException.class, thrownInTx.get().getCause());
        assertEquals("FAILED", savedEvent.getStatus());
        assertNotNull(savedEvent.getSetPayload());
        Map<String, Object> errorSet = realMapper.readValue(savedEvent.getSetPayload(), new TypeReference<>() {});
        Map<String, Object> events = (Map<String, Object>) errorSet.get("events");
        Map<String, Object> asyncResp = (Map<String, Object>) events.get(ScimAsyncEventService.ASYNC_RESP_EVENT_URI);
        assertEquals("500", asyncResp.get("status"));
        verify(asyncEventRepository).transitionPendingToFailed(eq(savedEvent.getTxnId()), any(Instant.class), any(String.class));
    }
}
