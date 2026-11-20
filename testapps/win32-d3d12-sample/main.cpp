#include <windows.h>
#include <d3d12.h>
#include <dxgi1_4.h>
#include <stdio.h>

template <class T>
struct ComPtr {
    T* value = nullptr;
    ~ComPtr() { if (value) value->Release(); }
    T* operator->() const { return value; }
    T** put() { return &value; }
};

static int failed(const char* operation, HRESULT result) {
    fprintf(stderr, "%s failed (0x%08lx)\n", operation, static_cast<unsigned long>(result));
    return 1;
}

int main() {
    ComPtr<IDXGIFactory4> factory;
    HRESULT hr = CreateDXGIFactory2(0, IID_PPV_ARGS(factory.put()));
    if (FAILED(hr)) return failed("CreateDXGIFactory2", hr);

    ComPtr<IDXGIAdapter1> adapter;
    hr = factory->EnumAdapters1(0, adapter.put());
    if (FAILED(hr)) return failed("EnumAdapters1", hr);

    DXGI_ADAPTER_DESC1 adapterDesc = {};
    hr = adapter->GetDesc1(&adapterDesc);
    if (FAILED(hr)) return failed("GetDesc1", hr);

    ComPtr<ID3D12Device> device;
    hr = D3D12CreateDevice(adapter.value, D3D_FEATURE_LEVEL_11_0, IID_PPV_ARGS(device.put()));
    if (FAILED(hr)) return failed("D3D12CreateDevice", hr);

    D3D12_COMMAND_QUEUE_DESC queueDesc = {};
    queueDesc.Type = D3D12_COMMAND_LIST_TYPE_DIRECT;
    ComPtr<ID3D12CommandQueue> queue;
    hr = device->CreateCommandQueue(&queueDesc, IID_PPV_ARGS(queue.put()));
    if (FAILED(hr)) return failed("CreateCommandQueue", hr);

    ComPtr<ID3D12Device> parent;
    hr = queue->GetDevice(IID_PPV_ARGS(parent.put()));
    if (FAILED(hr)) return failed("GetDevice", hr);
    if (parent.value != device.value) {
        fprintf(stderr, "Queue returned a different device\n");
        return 1;
    }

    const auto luid = device->GetAdapterLuid();
    if (luid.LowPart != adapterDesc.AdapterLuid.LowPart ||
        luid.HighPart != adapterDesc.AdapterLuid.HighPart) {
        fprintf(stderr, "Device and adapter LUIDs differ\n");
        return 1;
    }

    D3D12_DESCRIPTOR_RANGE range = {};
    range.RangeType = D3D12_DESCRIPTOR_RANGE_TYPE_SAMPLER;
    range.NumDescriptors = 1;
    range.OffsetInDescriptorsFromTableStart = D3D12_DESCRIPTOR_RANGE_OFFSET_APPEND;
    D3D12_ROOT_PARAMETER parameter = {};
    parameter.ParameterType = D3D12_ROOT_PARAMETER_TYPE_DESCRIPTOR_TABLE;
    parameter.DescriptorTable.NumDescriptorRanges = 1;
    parameter.DescriptorTable.pDescriptorRanges = &range;
    parameter.ShaderVisibility = D3D12_SHADER_VISIBILITY_PIXEL;
    D3D12_ROOT_SIGNATURE_DESC signature = {};
    signature.NumParameters = 1;
    signature.pParameters = &parameter;
    ComPtr<ID3DBlob> bytecode;
    hr = D3D12SerializeRootSignature(&signature, D3D_ROOT_SIGNATURE_VERSION_1, bytecode.put(), nullptr);
    if (FAILED(hr)) return failed("D3D12SerializeRootSignature", hr);

    ComPtr<ID3D12RootSignature> root;
    hr = device->CreateRootSignature(0, bytecode->GetBufferPointer(), bytecode->GetBufferSize(),
        IID_PPV_ARGS(root.put()));
    if (FAILED(hr)) return failed("CreateRootSignature", hr);

    D3D12_DESCRIPTOR_HEAP_DESC heapDesc = {};
    heapDesc.Type = D3D12_DESCRIPTOR_HEAP_TYPE_SAMPLER;
    heapDesc.NumDescriptors = 1;
    heapDesc.Flags = D3D12_DESCRIPTOR_HEAP_FLAG_SHADER_VISIBLE;
    ComPtr<ID3D12DescriptorHeap> samplerHeap;
    hr = device->CreateDescriptorHeap(&heapDesc, IID_PPV_ARGS(samplerHeap.put()));
    if (FAILED(hr)) return failed("CreateDescriptorHeap", hr);

    D3D12_SAMPLER_DESC sampler = {};
    sampler.Filter = D3D12_FILTER_MIN_MAG_MIP_LINEAR;
    sampler.AddressU = sampler.AddressV = sampler.AddressW = D3D12_TEXTURE_ADDRESS_MODE_CLAMP;
    sampler.MaxAnisotropy = 1;
    sampler.ComparisonFunc = D3D12_COMPARISON_FUNC_NEVER;
    sampler.MaxLOD = 8.0f;
    device->CreateSampler(&sampler, samplerHeap->GetCPUDescriptorHandleForHeapStart());

    ComPtr<ID3D12CommandAllocator> allocator;
    hr = device->CreateCommandAllocator(D3D12_COMMAND_LIST_TYPE_DIRECT, IID_PPV_ARGS(allocator.put()));
    if (FAILED(hr)) return failed("CreateCommandAllocator", hr);
    ComPtr<ID3D12GraphicsCommandList> list;
    hr = device->CreateCommandList(0, D3D12_COMMAND_LIST_TYPE_DIRECT, allocator.value, nullptr,
        IID_PPV_ARGS(list.put()));
    if (FAILED(hr)) return failed("CreateCommandList", hr);
    list->SetDescriptorHeaps(1, &samplerHeap.value);
    list->SetGraphicsRootSignature(root.value);
    list->SetGraphicsRootDescriptorTable(0, samplerHeap->GetGPUDescriptorHandleForHeapStart());
    hr = list->Close();
    if (FAILED(hr)) return failed("Close", hr);
    ID3D12CommandList* lists[] = {list.value};
    queue->ExecuteCommandLists(1, lists);

    printf("D3D12 sampler binding recorded and submitted (vendor 0x%04x, device 0x%04x)\n",
        adapterDesc.VendorId, adapterDesc.DeviceId);
    return 0;
}
